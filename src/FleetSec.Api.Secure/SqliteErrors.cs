using Microsoft.Data.Sqlite;

namespace FleetSec.Api.Secure;

/// <summary>Identifies SQLite constraint errors by numeric code, never by message text.</summary>
internal static class SqliteErrors
{
    // SQLite result codes (https://www.sqlite.org/rescode.html, Result and Error Codes):
    // SQLITE_CONSTRAINT = 19 and SQLITE_CONSTRAINT_UNIQUE = 2067.
    // Microsoft.Data.Sqlite exposes both in SqliteException.SqliteErrorCode and
    // SqliteException.SqliteExtendedErrorCode
    // (https://learn.microsoft.com/dotnet/standard/data/sqlite/database-errors).
    private const int Constraint = 19;
    private const int ConstraintUnique = 2067;

    public static bool IsUniqueConstraintViolation(SqliteException exception) =>
        exception.SqliteErrorCode == Constraint
        && exception.SqliteExtendedErrorCode == ConstraintUnique;
}
