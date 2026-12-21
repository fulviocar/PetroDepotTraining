namespace PetroDepot.Api.Models;

public sealed record VisitSummaryDto(
    int Id,
    string Plate,
    string Product,
    string Status
);