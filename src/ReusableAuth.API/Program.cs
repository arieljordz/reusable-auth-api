using Microsoft.AspNetCore.WebUtilities;
using ReusableAuth.API.Extensions;
using ReusableAuth.Application;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Infrastructure;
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

app.UseExceptionHandler();

// Empty 4xx/5xx responses (unknown route, 401/403 from authorization) get the standard envelope too.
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

app.UseHttpsRedirection();

app.UseAuthorization();

app.MapControllers();
app.MapHealthChecks("/health");

app.Run();

/// <summary>Entry point; public so integration tests can host the API with WebApplicationFactory.</summary>
public partial class Program;
