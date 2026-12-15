// A resource API that accepts access tokens issued by ReusableAuth for the "sample-api" scope.
//
//   GET /api/public   anyone
//   GET /api/me       any valid token for this API: who is calling, through which application
//   GET /api/orders   only callers holding the "Orders.View" permission in their token
//
// ReusableAuth signs in the user and puts their permissions for the calling application in the token. What a permission
// allows (which orders a user may see, for instance) is this API's business.

using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

var authority = builder.Configuration["ReusableAuth:Authority"]
    ?? throw new InvalidOperationException("Set ReusableAuth:Authority to the identity provider URL.");
var audience = builder.Configuration["ReusableAuth:Audience"]
    ?? throw new InvalidOperationException("Set ReusableAuth:Audience to this API's audience.");

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        // Issuer and signing keys come from the discovery document; keys are refreshed when they rotate.
        options.Authority = authority;
        options.Audience = audience;
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidAudience = audience,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            // OpenIddict marks access tokens with the "at+jwt" type, so ID tokens cannot be replayed as access tokens.
            ValidTypes = ["at+jwt"],
            NameClaimType = "name",
            RoleClaimType = "role",
            ClockSkew = TimeSpan.FromSeconds(30),
        };
    });

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("Orders.View", policy => policy.RequireClaim("permission", "Orders.View"));

// Browser apps call this API directly, so it needs its own CORS allowlist.
builder.Services.AddCors(options => options.AddDefaultPolicy(policy => policy
    .WithOrigins(builder.Configuration.GetSection("AllowedOrigins").Get<string[]>() ?? [])
    .WithHeaders("Authorization")
    .WithMethods("GET")));

var app = builder.Build();

app.UseCors();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/api/public", () => new { message = "Anyone can read this." });

app.MapGet("/api/me", (ClaimsPrincipal user) => new
{
    subject = user.FindFirstValue("sub"),
    name = user.FindFirstValue("name"),
    client = user.FindFirstValue("client_id"),
    scopes = user.FindFirstValue("scope")?.Split(' ') ?? [],
    permissions = user.FindAll("permission").Select(claim => claim.Value),
}).RequireAuthorization();

app.MapGet("/api/orders", () => new[]
{
    new { id = 1001, total = 59.90m, status = "Shipped" },
    new { id = 1002, total = 12.50m, status = "Processing" },
}).RequireAuthorization("Orders.View");

app.Run();
