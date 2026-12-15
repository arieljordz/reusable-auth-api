using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.WebUtilities;
using ReusableAuth.API.Configuration;
using ReusableAuth.API.Extensions;
using ReusableAuth.API.Middleware;
using ReusableAuth.Application;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Infrastructure;
using ReusableAuth.Infrastructure.Persistence;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSerilog((services, logger) => logger
    .ReadFrom.Configuration(services.GetRequiredService<IConfiguration>())
    .ReadFrom.Services(services));

builder.Services
    .AddApplication()
    .AddInfrastructure()
    .AddApiServices();

var app = builder.Build();

await app.Services.InitializeDatabaseAsync();

// Before anything that reads the client IP or scheme (rate limits, audit log, HTTPS checks, OpenIddict).
app.UseReverseProxySupport();

// Next, so the headers are on every response, error pages included.
app.UseMiddleware<SecurityHeadersMiddleware>();

app.UseExceptionHandler();

// Empty 4xx/5xx responses (unknown route, 401/403 from authorization) get the standard envelope too.
// OpenIddict writes its own protocol error bodies, so they are left alone.
app.UseStatusCodePages(async context =>
{
    var response = context.HttpContext.Response;
    var message = ReasonPhrases.GetReasonPhrase(response.StatusCode);
    await response.WriteAsJsonAsync(ApiResponse.Fail(string.IsNullOrEmpty(message) ? "Request failed." : message));
});

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseSerilogRequestLogging();

if (app.Environment.IsDevelopment())
{
    app.UseSwaggerDocumentation();
}

// Health probes come from orchestrators over plain HTTP inside the network; everything else is redirected to HTTPS.
app.UseWhen(
    context => !context.Request.Path.StartsWithSegments("/health"),
    branch => branch.UseHttpsRedirection());

// Browser apps on other origins may call the token, userinfo, revocation and discovery endpoints; nothing else.
app.UseWhen(
    context => context.Request.Path.StartsWithSegments("/connect") || context.Request.Path.StartsWithSegments("/.well-known"),
    branch => branch.UseCors(ProtocolCorsOptions.PolicyName));

app.UseRateLimiter();

// OpenIddict handles the protocol endpoints inside UseAuthentication and passes the ones it delegates to the controllers.
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers().RequireAuthorization();
// Liveness (the process answers) for restarts, readiness (the database answers) for load balancers; /health runs every check.
app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false }).AllowAnonymous();
app.MapHealthChecks("/health/ready", new HealthCheckOptions
{
    Predicate = check => check.Tags.Contains(DatabaseHealthCheck.ReadinessTag),
}).AllowAnonymous();
app.MapHealthChecks("/health").AllowAnonymous();

await app.RunAsync();

/// <summary>Entry point; public so integration tests can host the API with WebApplicationFactory.</summary>
public partial class Program;
