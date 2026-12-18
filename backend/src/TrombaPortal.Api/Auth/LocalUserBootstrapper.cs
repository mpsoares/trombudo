using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using TrombaPortal.Infrastructure.Entities;
using TrombaPortal.Infrastructure.Persistence;

namespace TrombaPortal.Api.Auth;

/// <summary>
/// Creates the first Admin from <c>AUTH_BOOTSTRAP_ADMIN_EMAIL</c>/<c>AUTH_BOOTSTRAP_ADMIN_PASSWORD</c> when local sign-in is
/// enabled and no Admin exists yet. The account must change that password on first login. The password is never logged.
/// </summary>
public static class LocalUserBootstrapper
{
    public static async Task<bool> RunAsync(IServiceProvider services, CancellationToken ct)
    {
        var options = AuthOptions.Load(services.GetRequiredService<IConfiguration>());
        var environment = services.GetRequiredService<IHostEnvironment>();
        var logger = services.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(LocalUserBootstrapper));

        if (string.IsNullOrWhiteSpace(options.BootstrapAdminEmail) || string.IsNullOrEmpty(options.BootstrapAdminPassword))
        {
            return false;
        }

        if (!options.IsLocalLoginEnabled(environment))
        {
            logger.LogInformation("Bootstrap admin is configured but local sign-in is off (AUTH_MODE={Mode}); skipping.", options.ResolveMode(environment));
            return false;
        }

        // Fail with the real reason instead of storing a password the policy would later reject on change.
        AuthOptionsValidator.ThrowIfInvalid(options, environment);

        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TrombaDbContext>();
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>();
        var clock = scope.ServiceProvider.GetRequiredService<TimeProvider>();

        if (await db.Users.AnyAsync(u => u.Role == UserRole.Admin, ct))
        {
            logger.LogInformation("An Admin user already exists; the bootstrap admin settings are ignored.");
            return false;
        }

        var email = User.NormalizeEmail(options.BootstrapAdminEmail);
        if (await db.Users.AnyAsync(u => u.Email == email, ct))
        {
            logger.LogWarning("Bootstrap admin email is already used by a non-Admin user; not creating an Admin. Promote that user or pick another email.");
            return false;
        }

        var now = clock.GetUtcNow();
        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = email,
            DisplayName = "Bootstrap Admin",
            AuthProvider = UserAuthProvider.Local,
            Role = UserRole.Admin,
            IsActive = true,
            MustChangePassword = true,
            SecurityStamp = User.NewSecurityStamp(),
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        user.PasswordHash = hasher.HashPassword(user, options.BootstrapAdminPassword);

        db.Users.Add(user);
        AuthAudit.Add(db, "system:bootstrap", "User.BootstrapAdminCreated", "User", user.Id.ToString(), now,
            new { user.Email, role = user.Role.ToString(), mustChangePassword = true });

        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            // Another replica may have won the race to create the same account. Anything else is a real failure.
            db.ChangeTracker.Clear();
            if (!await db.Users.AnyAsync(u => u.Email == email, ct))
            {
                throw;
            }

            logger.LogInformation("Bootstrap admin was created concurrently by another instance.");
            return false;
        }

        logger.LogInformation("Created the bootstrap Admin account {Email}. It must change its password on first sign-in.", email);
        return true;
    }
}
