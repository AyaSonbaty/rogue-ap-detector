using Microsoft.EntityFrameworkCore;
using RogueApDetector.Api.Data;
using RogueApDetector.Api.Endpoints;
using RogueApDetector.Api.Notifications;
using RogueApDetector.Api.Settings;

var builder = WebApplication.CreateBuilder(args);

// The API key and the Telegram token live in user-secrets. They are loaded automatically
// in the Development environment; this also loads them if the app runs in another one.
if (!builder.Environment.IsDevelopment())
{
    builder.Configuration.AddUserSecrets<Program>(optional: true);
}

builder.Services.AddOptions<DeviceApiOptions>()
    .Bind(builder.Configuration.GetSection(DeviceApiOptions.SectionName))
    .Validate(
        o => !string.IsNullOrWhiteSpace(o.ApiKey) && o.ApiKey.Length >= 16,
        "DeviceApi:ApiKey is missing or shorter than 16 characters. In the project folder run: dotnet user-secrets set \"DeviceApi:ApiKey\" \"<your key>\"")
    .Validate(o => o.OnlineWindowSeconds is >= 5 and <= 600, "DeviceApi:OnlineWindowSeconds must be between 5 and 600.")
    .ValidateOnStart();

builder.Services.Configure<TelegramOptions>(builder.Configuration.GetSection(TelegramOptions.SectionName));

var connectionString = builder.Configuration.GetConnectionString("Default")
    ?? throw new InvalidOperationException("ConnectionStrings:Default is missing in appsettings.json.");
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlServer(connectionString));

builder.Services.AddSingleton<TelegramQueue>();
builder.Services
    .AddHttpClient(TelegramNotifier.HttpClientName, client => client.Timeout = TimeSpan.FromSeconds(10))
    .RemoveAllLoggers();  // the request URL contains the bot token, so it is never written to the log
builder.Services.AddHostedService<TelegramNotifier>();

var app = builder.Build();

// Create the database and its tables on the first run (no migrations needed for this demo).
await using (var scope = app.Services.CreateAsyncScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    try
    {
        await db.Database.EnsureCreatedAsync();
    }
    catch (Exception ex)
    {
        app.Logger.LogCritical(
            ex,
            "Cannot open or create the database. Check that SQL Server LocalDB is installed (run: sqllocaldb info) and check ConnectionStrings:Default in appsettings.json.");
        throw;
    }
}

app.UseDefaultFiles();  // "/" serves wwwroot/index.html (the dashboard)
app.UseStaticFiles();
app.MapApiEndpoints();

app.Run();
