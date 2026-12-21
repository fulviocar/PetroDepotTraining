namespace PetroDepot.Web.Models;
public sealed class Visit
{
    public int Id { get; set; }
    public string Plate { get; set; } = "";
    public string Driver { get; set; } = "";
    public string Product { get; set; } = "";
    public string Status { get; set; } = "";
    public string Arrival { get; set; } = "";
}
