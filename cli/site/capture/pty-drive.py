"""Drive a terminal program in a pseudo-terminal and record its raw output.

usage: pty-drive.py <cols> <rows> <script.json> <outdir> -- <command...>

script.json: [{"keys": "<text, \\u escapes ok>", "wait": <seconds>, "snap": "<name>"}, ...]
Each snap writes <outdir>/<name>.vt holding every byte the program wrote so far,
which a terminal emulator replays to reproduce the screen at that moment.
"""
import fcntl, json, os, pty, select, struct, sys, termios, time

def main():
    sep = sys.argv.index("--")
    cols, rows, script, outdir = sys.argv[1:sep]
    cmd = sys.argv[sep + 1:]
    steps = json.load(open(script, encoding="utf-8"))
    os.makedirs(outdir, exist_ok=True)
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(TERM="xterm-256color", COLORTERM="truecolor", COLUMNS=cols, LINES=rows)
        os.execvp(cmd[0], cmd)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", int(rows), int(cols), 0, 0))
    buf = bytearray()

    def pump(seconds):
        end = time.time() + seconds
        while True:
            left = end - time.time()
            if left <= 0:
                return
            r, _, _ = select.select([fd], [], [], left)
            if r:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    return
                if not data:
                    return
                buf.extend(data)
                # answer cursor-position queries so the program does not stall
                if b"\x1b[6n" in data:
                    os.write(fd, f"\x1b[{rows};1R".encode())

    for step in steps:
        if "keys" in step:
            for ch in step["keys"]:
                os.write(fd, ch.encode())
                pump(step.get("keyDelay", 0.05))
        pump(step.get("wait", 0.5))
        if "snap" in step:
            open(os.path.join(outdir, step["snap"] + ".vt"), "wb").write(bytes(buf))
    try:
        os.kill(pid, 9)
    except OSError:
        pass

main()
