# PetroDepotTraining

A deliberately vulnerable .NET 10 training application for the Cybersecurity for Developers course.

## Solution structure

Open `PetroDepotTraining.sln` in Visual Studio. Both projects are included in the same solution:

- `PetroDepot.Web`: ASP.NET Core MVC frontend. It calls the API through a named `HttpClient` (`PetroDepotApi`). It does not connect to SQLite directly.
- `PetroDepot.Api`: ASP.NET Core Minimal API. It owns and accesses the SQLite database.
- `PetroDepot.Web/wwwroot/uploads`: simulated transport documents used by the file download labs.

The intentionally vulnerable baseline is for isolated local training only. Do not expose it to production networks or real depot/OT infrastructure.

## Build the whole solution

From the directory containing `PetroDepotTraining.sln`:

```powershell
dotnet restore .\PetroDepotTraining.sln
dotnet build .\PetroDepotTraining.sln
```

## Run the applications

Start the API first, either by setting `PetroDepot.Api` as the startup project in Visual Studio or from a terminal:

```powershell
cd PetroDepot.Api
dotnet run --urls http://localhost:5081
```

The API initializes the SQLite database and exposes Swagger at `http://localhost:5081/swagger`.

Then start the MVC application in another terminal (or start `PetroDepot.Web` from Visual Studio):

```powershell
cd PetroDepot.Web
dotnet run --urls http://localhost:5080
```

Open `http://localhost:5080`.

In Visual Studio, you can also configure multiple startup projects and start both `PetroDepot.Api` and `PetroDepot.Web` together. Keep the API available at `http://localhost:5081`, matching `ApiSettings:BaseUrl` in the Web project's `appsettings.json`.

## SQL Injection lab

The MVC search form sends its search term to `GET /api/visits/search`. The vulnerable SQL concatenation is in the API endpoint, so the same SQL Injection can be demonstrated directly in Swagger or indirectly through the MVC search page.

## Configuration

Change `ApiSettings:BaseUrl` in `PetroDepot.Web/appsettings.json` if the API runs on a different address or port.
