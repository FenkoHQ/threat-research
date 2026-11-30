# Detection notes

## YARA

- `PavinLoader_Stage1_MSBuildTask_Loader` matches both trojanized DLLs. It looks for the MSBuild task interfaces, API resolution through function pointers and the 256-slot handler table.
- `PavinLoader_Stage1_Rebus_Resources` matches the Rebus build by its resource names.
- `PavinLoader_Embedded_Stage2` matches `WriterProxy` and `DepartmentStore`, including copies with the PE and CLR headers zeroed.

## Sigma

The four rules are experimental.

- **Named kits.** `NovosUpdater.exe` or `FileController.exe` with the matching `.csproj`. NovosUpdater also needs `/nodereuse:false`.
- **MSBuild from a user directory.** A hunting rule. Developer builds match too. `OriginalFileName` needs PE-aware telemetry, such as Sysmon. Security event 4688 does not have it.
- **DNS.** The 17 host candidates. Normalize case and trailing dots. DNS over HTTPS bypasses local DNS logs.
- **HTTP.** The stage request paths, matched on `cs-uri-stem`. Needs a source that sees decrypted traffic.
