using FleetSec.Api.Secure;
using Microsoft.Data.Sqlite;

namespace FleetSec.Api.Secure.Tests;

public class DbUserConflictTests
{
    private static void WithTemporaryDatabase(Action test)
    {
        var directory = Path.Combine(Path.GetTempPath(), "fleetsec-db-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var dbPath = Path.Combine(directory, "fleetsec.db");
        var previous = Environment.GetEnvironmentVariable("FLEETSEC_DB");
        Environment.SetEnvironmentVariable("FLEETSEC_DB", dbPath);
        try
        {
            Db.Initialize();
            test();
        }
        finally
        {
            Environment.SetEnvironmentVariable("FLEETSEC_DB", previous);
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [Fact]
    public void DuplicateUsername_RaisesUniqueConstraintIdentifiedByHelper()
    {
        WithTemporaryDatabase(() =>
        {
            const string username = "duplicate.probe";
            var firstId = Db.InsertUser(username, "hash", "driver", "Duplicate Probe");
            Assert.True(firstId > 0);

            var exception = Assert.Throws<SqliteException>(
                () => Db.InsertUser(username, "hash", "driver", "Duplicate Probe"));

            Assert.Equal(19, exception.SqliteErrorCode);
            Assert.Equal(2067, exception.SqliteExtendedErrorCode);
            Assert.True(SqliteErrors.IsUniqueConstraintViolation(exception));
        });
    }

    [Fact]
    public void NotNullViolation_OnUsersTable_IsNotIdentifiedAsUniqueConstraint()
    {
        WithTemporaryDatabase(() =>
        {
            using (var conn = Db.Open())
            using (var schema = conn.CreateCommand())
            {
                schema.CommandText = """
                    DROP TABLE users;
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY,
                        username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL,
                        display_name TEXT NOT NULL,
                        required_marker TEXT NOT NULL
                    );
                    """;
                schema.ExecuteNonQuery();
            }

            var exception = Assert.Throws<SqliteException>(
                () => Db.InsertUser("notnull.probe", "hash", "driver", "Not Null Probe"));

            Assert.Equal(19, exception.SqliteErrorCode);
            Assert.Equal(1299, exception.SqliteExtendedErrorCode);
            Assert.False(SqliteErrors.IsUniqueConstraintViolation(exception));
        });
    }
}
