using System;
using System.Linq;
using System.Threading.Tasks;
using jVision.Server.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace jVision.Server.Data
{
    // The team's fixed logins. Registration is disabled, so these are the only
    // accounts that can exist. Only ASP.NET Identity password HASHES live here
    // (PBKDF2, the same value stored in AspNetUsers.PasswordHash) -- never the
    // plaintext passwords.
    //
    // Runs on every startup: a missing account is created with its hash, and an
    // existing account whose hash differs is reset to the one below. So a wiped
    // jvis.db still comes back with the same six logins.
    //
    // To change a password: log in once with a temporary build that sets it,
    // or set it in the DB, then copy the new AspNetUsers.PasswordHash here.
    public static class SeedUsers
    {
        private static readonly (string UserName, string PasswordHash)[] Accounts =
        {
            ("a", "AQAAAAEAACcQAAAAED3B407kE2xMW7jSYSRzM28rCS/Y5pedn8WR3JOE0fv5DUlaeKTQa+0c+WF6mpW3Xw=="),
            ("o", "AQAAAAEAACcQAAAAEKHwQ/TrAVPZCnrgnKr+cn6c8B/wb/byQ0gsTkbT+3azD6heNlJMqT+UIIiY/nj2Qg=="),
            ("i", "AQAAAAEAACcQAAAAEETOWGEIm6oe9NmmAzv44CjDUzuFmPkFoLrDurVEz2M4go/yPu5aVn9/06pQmR9UYg=="),
            ("s", "AQAAAAEAACcQAAAAEA2LqC7Jj2wkUUuYa4qb0f3/G5Rkzi3Kft4s3J/G0SeRpGnu41UjUu7qkYgcY01rNw=="),
            ("j", "AQAAAAEAACcQAAAAEKjDMlQi6cj73wvaMH8YPAhzPayv9jZpSQuas8bp62WejPMxJUAiHwGIfqROR2bRwQ=="),
            ("m", "AQAAAAEAACcQAAAAEBiU06g7E5HAQhmcCHKDkHwOYVRQ8Sbu+0+ul5JoppDfVKC0QSwtcjQU5O2MSNZYzg=="),
        };

        public static async Task EnsureAsync(IServiceProvider services)
        {
            var users = services.GetRequiredService<UserManager<ApplicationUser>>();
            var log = services.GetRequiredService<ILoggerFactory>().CreateLogger("SeedUsers");

            foreach (var (name, hash) in Accounts)
            {
                var user = await users.FindByNameAsync(name);
                if (user == null)
                {
                    // CreateAsync(user) without a password keeps PasswordHash as set.
                    Check(await users.CreateAsync(new ApplicationUser { UserName = name, PasswordHash = hash }), name, "create");
                    log.LogInformation("Created account {User}", name);
                    continue;
                }

                if (user.PasswordHash != hash)
                {
                    user.PasswordHash = hash;
                    Check(await users.UpdateSecurityStampAsync(user), name, "reset password");
                    log.LogInformation("Reset password for {User}", name);
                }
                await users.SetLockoutEndDateAsync(user, null);
            }

            var extra = users.Users.Select(u => u.UserName).ToList()
                .Where(n => !Accounts.Any(a => a.UserName == n)).ToList();
            if (extra.Any())
                log.LogWarning("Accounts not in the fixed list still exist: {Users}", string.Join(", ", extra));
        }

        private static void Check(IdentityResult r, string user, string step)
        {
            if (!r.Succeeded)
                throw new InvalidOperationException(
                    $"SeedUsers: {step} failed for '{user}': " +
                    string.Join("; ", r.Errors.Select(e => e.Description)));
        }
    }
}
