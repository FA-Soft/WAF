using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using FASoft.Waf.Data;

namespace FASoft.Waf.Web;

/// <summary>The signed-in user must be a WAF Administrator (the role directly, or through a team).</summary>
public sealed class AdministratorRequirement : IAuthorizationRequirement
{
}

/// <summary>
/// Checks <see cref="AdministratorRequirement"/> against <c>identity.db</c> on every request: removing someone's access
/// (the role, a team membership, the account) takes effect at their next request, not at the end of their session.
/// The admin UI has little traffic, so the lookup costs nothing.
/// </summary>
public sealed class AdministratorHandler(UserManager<IdentityUser> users, AdminDirectory directory) : AuthorizationHandler<AdministratorRequirement>
{
    /// <summary>The pages of one's own account: /account, /account/two-factor, /account/history, /account/routes.</summary>
    internal static bool IsAccountPage(PathString path) =>
        path.Equals("/account", StringComparison.OrdinalIgnoreCase)
        || path.Equals(AdminIdentity.TwoFactorPath, StringComparison.OrdinalIgnoreCase)
        || path.Equals(AdminIdentity.HistoryPath, StringComparison.OrdinalIgnoreCase)
        || path.Equals(AdminIdentity.OpenRoutesPath, StringComparison.OrdinalIgnoreCase);

    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, AdministratorRequirement requirement)
    {
        ArgumentNullException.ThrowIfNull(context);

        var id = users.GetUserId(context.User);
        if (id is null)
        {
            return;
        }

        // Everybody who is signed in may manage their own account (password, two-factor sign-in, login history).
        if (context.Resource is HttpContext http && IsAccountPage(http.Request.Path))
        {
            context.Succeed(requirement);
            return;
        }

        if (await directory.IsAdministratorAsync(id).ConfigureAwait(false))
        {
            context.Succeed(requirement);
        }
    }
}

/// <summary>Registers who may use the admin UI.</summary>
public static class AdministratorAuthorization
{
    /// <summary>Where a signed-in user without the role is sent.</summary>
    public const string NoAccessPath = "/account/no-access";

    /// <summary>Where a user who was invited and has not finished the setup is sent.</summary>
    public const string WelcomePath = "/account/welcome";

    /// <summary>The policy of the pages everybody who is signed in may use: their own account.</summary>
    public const string SignedInPolicy = "SignedIn";

    public static IServiceCollection AddAdministratorAuthorization(this IServiceCollection services)
    {
        services.AddAuthorization(options =>
        {
            options.DefaultPolicy = new AuthorizationPolicyBuilder()
                .RequireAuthenticatedUser()
                .AddRequirements(new AdministratorRequirement())
                .Build();
            options.AddPolicy(SignedInPolicy, policy => policy.RequireAuthenticatedUser());
        });
        services.AddScoped<IAuthorizationHandler, AdministratorHandler>();
        services.AddScoped<AdminDirectory>();
        return services;
    }
}
