using Microsoft.Data.Sqlite;

namespace FleetSec.Api.Secure;

internal sealed record DriverRecord(
    int Id,
    int UserId,
    string Plate,
    string FullName,
    string Document,
    string Email,
    string Phone);

internal sealed record VehicleRecord(int Id, string Plate, string Model, int DriverId, string Status);

internal sealed record UserRecord(int Id, string Username, string Role, string DisplayName);

/// <summary>SQLite lab database. All rows are fictitious (example.test, 100000000X, FLT00X).</summary>
internal static class Db
{
    public const string DemoPassword = "FleetSec!Demo2026";

    private static string _dbPath = string.Empty;

    internal static string DatabasePath => _dbPath;

    public static void Initialize()
    {
        InitializeSchema(ResolveProductionPath());
    }

    internal static string ResolveProductionPath() =>
        Environment.GetEnvironmentVariable("FLEETSEC_DB")
        ?? Path.Combine(AppContext.BaseDirectory, "data", "fleetsec.db");

    internal static void InitializeSchema(string dbPath)
    {
        _dbPath = dbPath;
        Directory.CreateDirectory(Path.GetDirectoryName(_dbPath)!);
        if (File.Exists(_dbPath))
        {
            File.Delete(_dbPath);
        }

        using var conn = Open();
        using var schema = conn.CreateCommand();
        schema.CommandText = """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                display_name TEXT NOT NULL
            );
            CREATE TABLE drivers (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                plate TEXT NOT NULL,
                full_name TEXT NOT NULL,
                document TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL
            );
            CREATE TABLE vehicles (
                id INTEGER PRIMARY KEY,
                plate TEXT NOT NULL,
                model TEXT NOT NULL,
                driver_id INTEGER NOT NULL,
                status TEXT NOT NULL
            );
            """;
        schema.ExecuteNonQuery();

        AddUser(conn, 1, "conductor.demo", "driver", "Ana Torres (ficticio)");
        AddUser(conn, 2, "supervisor.demo", "supervisor", "Carlos Mendoza (ficticio)");
        AddUser(conn, 3, "admin.demo", "admin", "Admin Demo (ficticio)");
        AddUser(conn, 4, "probe.lockout", "driver", "Probe Lockout (ficticio)");

        AddDriver(conn, 1, 1, "FLT001", "Ana Torres (ficticio)", "1000000001", "ana.torres@example.test", "+573000000001");
        AddDriver(conn, 2, 2, "FLT002", "Carlos Mendoza (ficticio)", "1000000002", "carlos.mendoza@example.test", "+573000000002");
        AddDriver(conn, 3, 3, "FLT003", "Admin Demo (ficticio)", "1000000003", "admin.demo@example.test", "+573000000003");

        AddVehicle(conn, 1, "FLT001", "Kenworth T680 (ficticio)", 1, "active");
        AddVehicle(conn, 2, "FLT002", "Volvo FH16 (ficticio)", 2, "active");
        AddVehicle(conn, 3, "FLT003", "Scania R500 (ficticio)", 3, "maintenance");
    }

    internal static TemporaryDatabaseScope UseTemporaryDatabase(string dbPath)
    {
        var previousPath = _dbPath;
        InitializeSchema(dbPath);
        return new TemporaryDatabaseScope(dbPath, previousPath);
    }

    internal sealed class TemporaryDatabaseScope : IDisposable
    {
        private readonly string _temporaryPath;
        private readonly string _previousPath;
        private bool _disposed;

        internal TemporaryDatabaseScope(string temporaryPath, string previousPath)
        {
            _temporaryPath = temporaryPath;
            _previousPath = previousPath;
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            try
            {
                using var connection = new SqliteConnection($"Data Source={_temporaryPath}");
                SqliteConnection.ClearPool(connection);
            }
            finally
            {
                _dbPath = _previousPath;
            }
        }
    }

    public static SqliteConnection Open()
    {
        var conn = new SqliteConnection($"Data Source={_dbPath}");
        conn.Open();
        return conn;
    }

    public static UserRecord? FindUser(string username)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, username, role, display_name FROM users WHERE username = @username";
        cmd.Parameters.AddWithValue("@username", username);
        using var reader = cmd.ExecuteReader();
        return reader.Read()
            ? new UserRecord(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3))
            : null;
    }

    public static string? FindPasswordHash(string username)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT password_hash FROM users WHERE username = @username";
        cmd.Parameters.AddWithValue("@username", username);
        return cmd.ExecuteScalar() as string;
    }

    public static DriverRecord? FindDriver(int id)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, user_id, plate, full_name, document, email, phone FROM drivers WHERE id = @id";
        cmd.Parameters.AddWithValue("@id", id);
        using var reader = cmd.ExecuteReader();
        return reader.Read()
            ? new DriverRecord(
                reader.GetInt32(0),
                reader.GetInt32(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6))
            : null;
    }

    public static bool UpdatePasswordHash(string username, string passwordHash)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE users SET password_hash = @password_hash WHERE username = @username";
        cmd.Parameters.AddWithValue("@password_hash", passwordHash);
        cmd.Parameters.AddWithValue("@username", username);
        return cmd.ExecuteNonQuery() > 0;
    }

    public static int InsertUser(string username, string passwordHash, string role, string displayName)
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO users (username, password_hash, role, display_name)
            VALUES (@username, @password_hash, @role, @display_name);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("@username", username);
        cmd.Parameters.AddWithValue("@password_hash", passwordHash);
        cmd.Parameters.AddWithValue("@role", role);
        cmd.Parameters.AddWithValue("@display_name", displayName);
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    public static List<UserRecord> ListUsers()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, username, role, display_name FROM users ORDER BY id";
        using var reader = cmd.ExecuteReader();
        var items = new List<UserRecord>();
        while (reader.Read())
        {
            items.Add(new UserRecord(reader.GetInt32(0), reader.GetString(1), reader.GetString(2), reader.GetString(3)));
        }

        return items;
    }

    private static void AddUser(SqliteConnection conn, int id, string username, string role, string displayName)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO users (id, username, password_hash, role, display_name) VALUES (@id, @username, @hash, @role, @name)";
        cmd.Parameters.AddWithValue("@id", id);
        cmd.Parameters.AddWithValue("@username", username);
        cmd.Parameters.AddWithValue("@hash", PasswordHasher.Hash(DemoPassword));
        cmd.Parameters.AddWithValue("@role", role);
        cmd.Parameters.AddWithValue("@name", displayName);
        cmd.ExecuteNonQuery();
    }

    private static void AddDriver(SqliteConnection conn, int id, int userId, string plate, string fullName, string document, string email, string phone)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO drivers (id, user_id, plate, full_name, document, email, phone) VALUES (@id, @user_id, @plate, @full_name, @document, @email, @phone)";
        cmd.Parameters.AddWithValue("@id", id);
        cmd.Parameters.AddWithValue("@user_id", userId);
        cmd.Parameters.AddWithValue("@plate", plate);
        cmd.Parameters.AddWithValue("@full_name", fullName);
        cmd.Parameters.AddWithValue("@document", document);
        cmd.Parameters.AddWithValue("@email", email);
        cmd.Parameters.AddWithValue("@phone", phone);
        cmd.ExecuteNonQuery();
    }

    private static void AddVehicle(SqliteConnection conn, int id, string plate, string model, int driverId, string status)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO vehicles (id, plate, model, driver_id, status) VALUES (@id, @plate, @model, @driver_id, @status)";
        cmd.Parameters.AddWithValue("@id", id);
        cmd.Parameters.AddWithValue("@plate", plate);
        cmd.Parameters.AddWithValue("@model", model);
        cmd.Parameters.AddWithValue("@driver_id", driverId);
        cmd.Parameters.AddWithValue("@status", status);
        cmd.ExecuteNonQuery();
    }
}
