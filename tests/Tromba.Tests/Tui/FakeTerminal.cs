using Tromba.Cli.Tui;

namespace Tromba.Tests.Tui;

/// <summary>Scripted terminal: a queue of keys and wait-conditions on the last drawn frame. Never touches the console.</summary>
internal sealed class FakeTerminal(int width = 140, int height = 40) : ITerminal
{
    private readonly Queue<object> _script = new();
    private readonly DateTime _deadline = DateTime.UtcNow.AddSeconds(30);

    public int Width { get; set; } = width;
    public int Height { get; set; } = height;
    public int EnterCount { get; private set; }
    public int ExitCount { get; private set; }
    public List<List<string>> Frames { get; } = [];
    public Func<IReadOnlyList<string>, Exception?>? ThrowOnDraw { get; set; }

    public string LastFrameText => Frames.Count == 0 ? "" : string.Join("\n", Frames[^1].Select(Ansi.Strip));

    public FakeTerminal Key(ConsoleKey key, char ch = '\0', ConsoleModifiers mods = 0)
    {
        _script.Enqueue(new ConsoleKeyInfo(ch, key, (mods & ConsoleModifiers.Shift) != 0, (mods & ConsoleModifiers.Alt) != 0, (mods & ConsoleModifiers.Control) != 0));
        return this;
    }

    public FakeTerminal Char(char c) => Key(char.IsLetter(c) ? Enum.Parse<ConsoleKey>(char.ToUpperInvariant(c).ToString()) : ConsoleKey.Oem1, c);

    public FakeTerminal Type(string text)
    {
        foreach (var c in text)
        {
            Char(c);
        }

        return this;
    }

    /// <summary>Hold further keys until the last frame contains <paramref name="text"/>.</summary>
    public FakeTerminal WaitFor(string text)
    {
        _script.Enqueue((Func<bool>)(() => LastFrameText.Contains(text, StringComparison.Ordinal)));
        return this;
    }

    public bool KeyAvailable
    {
        get
        {
            if (DateTime.UtcNow > _deadline)
            {
                // Safety net: never hang the suite; Ctrl+C quits from any screen.
                _script.Clear();
                _script.Enqueue(new ConsoleKeyInfo('\u0003', ConsoleKey.C, false, false, true));
            }

            while (_script.Count > 0 && _script.Peek() is Func<bool> wait)
            {
                if (!wait())
                {
                    return false;
                }

                _script.Dequeue();
            }

            return _script.Count > 0;
        }
    }

    public ConsoleKeyInfo ReadKey() => (ConsoleKeyInfo)_script.Dequeue();

    public void Enter() => EnterCount++;

    public void Exit() => ExitCount++;

    public void Draw(IReadOnlyList<string> lines)
    {
        if (ThrowOnDraw?.Invoke(lines) is { } ex)
        {
            throw ex;
        }

        Frames.Add([.. lines]);
    }
}
