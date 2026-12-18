using System.Text;
using Tromba.Cli;
using Tromba.IO;

if (!Console.IsOutputRedirected || OperatingSystem.IsWindows())
{
    try
    {
        Console.OutputEncoding = FileUtil.Utf8NoBom;
    }
    catch (IOException)
    {
        // Some hosts reject encoding changes; output stays valid UTF-16→console default.
    }
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

var stdout = new StreamWriter(Console.OpenStandardOutput(), FileUtil.Utf8NoBom) { AutoFlush = false, NewLine = "\n" };
var stderr = new StreamWriter(Console.OpenStandardError(), FileUtil.Utf8NoBom) { AutoFlush = true, NewLine = "\n" };
int code;
try
{
    var interactive = !Console.IsOutputRedirected && !Console.IsInputRedirected;
    code = await CliApp.RunAsync(args, stdout, stderr, stdoutIsTerminal: !Console.IsOutputRedirected, ct: cts.Token, terminal: interactive ? new Tromba.Cli.Tui.ConsoleTerminal() : null);
}
finally
{
    await stdout.FlushAsync();
}

return code;
