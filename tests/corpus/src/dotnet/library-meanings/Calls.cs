using B = BCrypt.Net.BCrypt;
using static BCrypt.Net.BCrypt;

namespace Samples;

public static class Calls
{
    public static string Aliased(string password) => B.HashPassword(password);
    public static string Imported(string password) => HashPassword(password);
    public static string Qualified(string password) => global::BCrypt.Net.BCrypt.HashPassword(password);
}
