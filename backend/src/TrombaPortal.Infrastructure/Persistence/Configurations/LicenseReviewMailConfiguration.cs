using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class LicenseReviewMailConfiguration : IEntityTypeConfiguration<LicenseReviewMail>
{
    public void Configure(EntityTypeBuilder<LicenseReviewMail> builder)
    {
        builder.ToTable("license_review_mails");
        builder.HasKey(x => x.Key);
    }
}
