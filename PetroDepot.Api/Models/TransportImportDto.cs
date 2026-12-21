namespace PetroDepot.Api.Models;

public class TransportImportDto
{
    public string Plate { get; set; } = "";

    public string Product { get; set; } = "";

    public int DestinationTank { get; set; }
}