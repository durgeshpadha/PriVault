using CommunityToolkit.Mvvm.ComponentModel;
using PassCrate.App.Services;
using PassCrate.Core.Interfaces;
using System.ComponentModel;
using Microsoft.Extensions.DependencyInjection;

namespace PassCrate.App.ViewModels;

public interface ISensitiveStateViewModel
{
    void ClearSensitiveState();
}

public abstract partial class BaseViewModel : ObservableObject
{
    private static readonly IUserErrorMessageMapper ErrorMapper = new UserErrorMessageMapper();
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotBusy))]
    private bool isBusy;

    [ObservableProperty]
    private string errorMessage = string.Empty;

    public bool IsNotBusy => !IsBusy;

    protected IVaultSession VaultSession => IPlatformApplication.Current!.Services.GetRequiredService<IVaultSession>();
    private bool IsVaultDataView => this is DashboardViewModel or SearchViewModel or
        GroupDetailsViewModel or GroupEditorViewModel or SecretDetailsViewModel or
        SecretEditorViewModel or ConflictReviewViewModel;

    protected override void OnPropertyChanging(System.ComponentModel.PropertyChangingEventArgs args)
    {
        if (IsVaultDataView && VaultSession.HasOperation)
            VaultSession.ValidateAccess();
        base.OnPropertyChanging(args);
    }

    protected async Task RunBusyAsync(Func<Task> operation, string fallbackMessage)
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;
        ErrorMessage = string.Empty;
        IDisposable? access = null;
        try
        {
            if (IsVaultDataView) access = VaultSession.EnterOperation();
            await operation();
            if (access is not null) VaultSession.ValidateAccess();
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            access?.Dispose();
            access = null;
            if (this is ISensitiveStateViewModel sensitive) sensitive.ClearSensitiveState();
            SetErrorMessage(exception, fallbackMessage);
        }
        finally
        {
            access?.Dispose();
            IsBusy = false;
        }
    }

    protected void SetErrorMessage(Exception exception, string fallbackMessage)
    {
        var mapped = ErrorMapper.ToUserMessage(exception);
        ErrorMessage = string.IsNullOrWhiteSpace(mapped) ? fallbackMessage : mapped;
    }
}
