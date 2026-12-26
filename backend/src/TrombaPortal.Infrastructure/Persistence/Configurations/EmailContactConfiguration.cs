using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using TrombaPortal.Infrastructure.Entities;

namespace TrombaPortal.Infrastructure.Persistence.Configurations;

public sealed class EmailContactConfiguration : IEntityTypeConfiguration<EmailContact>
{
    public void Configure(EntityTypeBuilder<EmailContact> builder)
    {
        builder.ToTable("email_contacts");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Name).HasMaxLength(200).IsRequired();
        builder.Property(x => x.Address).HasMaxLength(254).IsRequired();
        builder.HasIndex(x => x.Address).IsUnique();
    }
}
