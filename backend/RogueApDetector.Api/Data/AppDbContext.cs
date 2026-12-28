using Microsoft.EntityFrameworkCore;
using RogueApDetector.Api.Models;

namespace RogueApDetector.Api.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<AlertEvent> Alerts => Set<AlertEvent>();

    public DbSet<Device> Devices => Set<Device>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<AlertEvent>(entity =>
        {
            entity.ToTable("Alerts");
            entity.HasKey(a => a.Id);
            entity.Property(a => a.DeviceId).HasMaxLength(64).IsRequired();
            entity.Property(a => a.State).HasMaxLength(16).IsRequired();
            entity.Property(a => a.Ssid).HasMaxLength(32).IsRequired();
            entity.Property(a => a.SuspectBssid).HasMaxLength(17).IsRequired();
            entity.Property(a => a.Encryption).HasMaxLength(32).IsRequired();
            entity.Property(a => a.Reasons).HasMaxLength(600).IsRequired();

            // The same event (retry) must never be stored twice.
            entity.HasIndex(a => new { a.DeviceId, a.EventId }).IsUnique();
        });

        modelBuilder.Entity<Device>(entity =>
        {
            entity.ToTable("Devices");
            entity.HasKey(d => d.DeviceId);
            entity.Property(d => d.DeviceId).HasMaxLength(64);
            entity.Property(d => d.LastState).HasMaxLength(32).IsRequired();
            entity.Property(d => d.TrustedSsid).HasMaxLength(32).IsRequired();
        });
    }
}
