using Npgsql;

namespace TrombaPortal.Api;

/// <summary>PostgreSQL cannot hold the character U+0000, neither in text nor in JSON. A request that contains one is the client's mistake.</summary>
internal static class UnstorableText
{
    public const string Detail = "The request contains the character U+0000, which the portal cannot store.";

    public static bool IsCauseOf(Exception? ex) =>
        (ex as PostgresException ?? ex?.InnerException as PostgresException)?.SqlState
            is PostgresErrorCodes.CharacterNotInRepertoire or PostgresErrorCodes.UntranslatableCharacter;
}
