using BtProximity.Service;

var builder = Host.CreateApplicationBuilder(args);
var cfgPath = Path.Combine(FileLog.Dir, "config.json");
FileLog.EnsureSecureDirectory();
if (FileLog.IsReparsePoint(cfgPath))
    throw new IOException($"检测到配置文件为符号链接/重解析点，已拒绝启动: {cfgPath}");
if (!File.Exists(cfgPath))
{
    File.WriteAllText(cfgPath, System.Text.Json.JsonSerializer.Serialize(new ServiceConfig(),
        new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
}
if (!FileLog.HardenFile(cfgPath))
    FileLog.Write("安全警告: 检测到 config.json 原所有者非 SYSTEM/Administrators，已重置访问权限");
builder.Configuration.AddJsonFile(cfgPath, optional: true, reloadOnChange: true);
builder.Services.Configure<ServiceConfig>(builder.Configuration);
builder.Services.AddWindowsService(o => o.ServiceName = "BtProximity");
if (Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
    builder.Services.AddSingleton<IHostLifetime, SessionAwareLifetime>();
builder.Services.AddHostedService<ProximityWorker>();
builder.Build().Run();
