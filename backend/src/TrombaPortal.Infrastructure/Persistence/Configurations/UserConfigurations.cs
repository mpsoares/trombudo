using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class UserConfiguration : IEntityTypeConfiguration<User>
{
    public void Configure(EntityTypeBuilder<User> builder)
    {
        builder.ToTable("users", t =>
        {
            t.HasCheckConstraint("ck_users_email_lowercase", "\"Email\" = lower(\"Email\")");
            t.HasCheckConstraint(
                "ck_users_local_has_password",
                "\"AuthProvider\" <> 'Local' OR \"PasswordHash\" IS NOT NULL");
        });
        builder.HasKey(x => x.Id);

        builder.Property(x => x.Email).HasMaxLength(320).IsRequired();
        builder.Property(x => x.EmailReviews).HasDefaultValue(true).HasSentinel(true);
        builder.Property(x => x.EmailDecisions).HasDefaultValue(true).HasSentinel(true);
        builder.Property(x => x.EmailReports).HasDefaultValue(true).HasSentinel(true);
        builder.Property(x => x.AiFixMonthlyTokenLimit).HasDefaultValue(0L).IsRequired();
        builder.Property(x => x.AiFixDailyRequestLimit).HasDefaultValue(50);
        builder.Property(x => x.DisplayName).HasMaxLength(200).IsRequired();
        builder.Property(x => x.AuthProvider).HasConversion<string>().HasMaxLength(16).IsRequired();
        builder.Property(x => x.ExternalSubject).HasMaxLength(200);
        builder.Property(x => x.PasswordHash).HasMaxLength(512);
        builder.Property(x => x.Role).HasConversion<string>().HasMaxLength(16).IsRequired();
        builder.Property(x => x.IsActive).HasDefaultValue(true).IsRequired();
        builder.Property(x => x.MustChangePassword).HasDefaultValue(false).IsRequired();
        builder.Property(x => x.FailedLoginCount).HasDefaultValue(0).IsRequired();
        builder.Property(x => x.SecurityStamp).HasMaxLength(64).IsRequired();
        builder.Property(x => x.CreatedAtUtc).IsRequired();
        builder.Property(x => x.UpdatedAtUtc).IsRequired();

        builder.HasIndex(x => x.Email).IsUnique();
        builder.HasIndex(x => new { x.AuthProvider, x.ExternalSubject })
            .IsUnique()
            .HasFilter("\"ExternalSubject\" IS NOT NULL");
        builder.HasIndex(x => new { x.Role, x.IsActive });
    }
}

public sealed class UserPersonalTokenConfiguration : IEntityTypeConfiguration<UserPersonalToken>
{
    public void Configure(EntityTypeBuilder<UserPersonalToken> builder)
    {
        builder.ToTable("user_personal_tokens");
        builder.HasKey(x => x.Id);

        builder.Property(x => x.UserId).IsRequired();
        builder.Property(x => x.Name).HasMaxLength(100).IsRequired();
        builder.Property(x => x.TokenPrefix).HasMaxLength(24).IsRequired();
        builder.Property(x => x.TokenHash).HasMaxLength(64).IsRequired();
        builder.Property(x => x.CreatedAtUtc).IsRequired();
        builder.Property(x => x.ExpiresAtUtc).IsRequired();
        builder.Property(x => x.RevokedBy).HasMaxLength(200);

        builder.HasOne<User>()
            .WithMany()
            .HasForeignKey(x => x.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(x => x.TokenHash).IsUnique();
        builder.HasIndex(x => new { x.UserId, x.RevokedAtUtc });
    }
}
