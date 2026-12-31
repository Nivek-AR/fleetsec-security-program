using FleetSec.Api.Secure;
using Microsoft.Data.Sqlite;

namespace FleetSec.Api.Secure.Tests;

[CollectionDefinition("Database", DisableParallelization = true)]
public sealed class DbCollectionDefinition
{
}

[Collection("Database")]
public class DbUserConflictTests
{
    private static void WithTemporaryDatabase(Action test)
    {
        var directory = Path.Combine(Path.GetTempPath(), "fleetsec-db-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var dbPath = Path.Combine(directory, "fleetsec.db");
        try
        {
            using (Db.UseTemporaryDatabase(dbPath))
            {
                test();
            }
        }
        finally
        {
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
    public void TemporaryDatabase_RestoresPreviousPathWhenDisposed()
    {
        var previousDirectory = Path.Combine(Path.GetTempPath(), "fleetsec-db-tests-" + Guid.NewGuid().ToString("N"));
        var temporaryDirectory = Path.Combine(Path.GetTempPath(), "fleetsec-db-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(previousDirectory);
        Directory.CreateDirectory(temporaryDirectory);
        var previousPath = Path.Combine(previousDirectory, "fleetsec.db");
        var temporaryPath = Path.Combine(temporaryDirectory, "fleetsec.db");
        try
        {
            using (Db.UseTemporaryDatabase(previousPath))
            {
                Assert.Equal(previousPath, Db.DatabasePath);

                using (Db.UseTemporaryDatabase(temporaryPath))
                {
                    Assert.Equal(temporaryPath, Db.DatabasePath);
                }

                Assert.Equal(previousPath, Db.DatabasePath);
                Assert.Equal(4, Db.ListUsers().Count);
            }
        }
        finally
        {
            if (Directory.Exists(previousDirectory))
            {
                Directory.Delete(previousDirectory, recursive: true);
            }

            if (Directory.Exists(temporaryDirectory))
            {
                Directory.Delete(temporaryDirectory, recursive: true);
            }
        }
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
