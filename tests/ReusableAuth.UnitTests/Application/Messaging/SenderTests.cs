using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Application;
using ReusableAuth.Application.Common.Interfaces;
using AppValidationException = ReusableAuth.Application.Common.Exceptions.ValidationException;

namespace ReusableAuth.UnitTests.Application.Messaging;

public sealed class SenderTests
{
    private static ServiceProvider BuildProvider(Action<IServiceCollection>? configure = null)
    {
        var services = new ServiceCollection();
        services.AddApplication();
        services.AddRequestHandlers(typeof(SenderTests).Assembly);
        services.AddValidatorsFromAssemblyContaining<SenderTests>(includeInternalTypes: true);
        configure?.Invoke(services);
        // No ValidateOnBuild: the real Application handlers are registered too and need Infrastructure services
        // these tests do not provide. Only the test handlers below are resolved.
        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true });
    }

    [Fact]
    public async Task Send_ValidQuery_ReturnsHandlerResult()
    {
        using var provider = BuildProvider();
        using var scope = provider.CreateScope();
        var sender = scope.ServiceProvider.GetRequiredService<ISender>();

        var result = await sender.Send(new EchoQuery("hello"), TestContext.Current.CancellationToken);

        Assert.Equal("echo: hello", result);
    }

    [Fact]
    public async Task Send_InvalidQuery_ThrowsValidationExceptionWithCamelCaseFieldAndSkipsHandler()
    {
        using var provider = BuildProvider();
        using var scope = provider.CreateScope();
        var sender = scope.ServiceProvider.GetRequiredService<ISender>();

        var exception = await Assert.ThrowsAsync<AppValidationException>(
            () => sender.Send(new EchoQuery(""), TestContext.Current.CancellationToken));

        var error = Assert.Single(exception.Errors);
        Assert.Equal("text", error.Field);
        Assert.Equal("Text is required.", error.Message);
    }

    [Fact]
    public async Task Send_RequestWithoutHandler_ThrowsInvalidOperationException()
    {
        using var provider = BuildProvider();
        using var scope = provider.CreateScope();
        var sender = scope.ServiceProvider.GetRequiredService<ISender>();

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => sender.Send(new UnhandledQuery(), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Send_RunsBehaviorsInRegistrationOrderAroundHandler()
    {
        var log = new List<string>();
        using var provider = BuildProvider(services =>
        {
            services.AddSingleton(log);
            services.AddScoped<IPipelineBehavior<TracedCommand, int>>(sp => new RecordingBehavior("outer", sp.GetRequiredService<List<string>>()));
            services.AddScoped<IPipelineBehavior<TracedCommand, int>>(sp => new RecordingBehavior("inner", sp.GetRequiredService<List<string>>()));
        });
        using var scope = provider.CreateScope();
        var sender = scope.ServiceProvider.GetRequiredService<ISender>();

        var result = await sender.Send(new TracedCommand(), TestContext.Current.CancellationToken);

        Assert.Equal(42, result);
        Assert.Equal(["outer:before", "inner:before", "handler", "inner:after", "outer:after"], log);
    }

    [Fact]
    public async Task Send_PassesCancellationTokenToHandler()
    {
        using var provider = BuildProvider();
        using var scope = provider.CreateScope();
        var sender = scope.ServiceProvider.GetRequiredService<ISender>();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => sender.Send(new EchoQuery("hello"), cts.Token));
    }

    public sealed record EchoQuery(string Text) : IQuery<string>;

    public sealed class EchoQueryValidator : AbstractValidator<EchoQuery>
    {
        public EchoQueryValidator() => RuleFor(x => x.Text).NotEmpty().WithMessage("Text is required.");
    }

    public sealed class EchoQueryHandler : IQueryHandler<EchoQuery, string>
    {
        public Task<string> Handle(EchoQuery request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult($"echo: {request.Text}");
        }
    }

    public sealed record UnhandledQuery : IQuery<string>;

    public sealed record TracedCommand : ICommand<int>;

    public sealed class TracedCommandHandler(List<string>? log = null) : ICommandHandler<TracedCommand, int>
    {
        public Task<int> Handle(TracedCommand request, CancellationToken cancellationToken)
        {
            log?.Add("handler");
            return Task.FromResult(42);
        }
    }

    private sealed class RecordingBehavior(string name, List<string> log) : IPipelineBehavior<TracedCommand, int>
    {
        public async Task<int> Handle(TracedCommand request, RequestHandlerDelegate<int> next, CancellationToken cancellationToken)
        {
            log.Add($"{name}:before");
            var result = await next();
            log.Add($"{name}:after");
            return result;
        }
    }
}
