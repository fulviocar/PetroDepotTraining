namespace PetroDepot.Api.Models;

public sealed class OperatorAccount
{
    public string Id { get; set; } = "";
    public string Username { get; set; } = "";
    public string PasswordHash { get; set; } = "";
}