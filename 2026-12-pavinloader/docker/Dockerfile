FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
WORKDIR /build
COPY stage2/devirt/Extract.csproj stage2/devirt/Program.cs ./
RUN dotnet publish -o /extractor --disable-build-servers

FROM python:3.12-slim
ENV DOTNET_ROOT=/usr/share/dotnet \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    HOME=/tmp
COPY --from=build /usr/share/dotnet/dotnet /usr/share/dotnet/dotnet
COPY --from=build /usr/share/dotnet/host /usr/share/dotnet/host
COPY --from=build /usr/share/dotnet/shared/Microsoft.NETCore.App /usr/share/dotnet/shared/Microsoft.NETCore.App
COPY --from=build /extractor /opt/devirt
RUN ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet \
    && python -I -m pip install --no-cache-dir setuptools==80.9.0 wheel==0.45.1
WORKDIR /build
COPY pyproject.toml ./
COPY stage1 ./stage1
COPY stage2 ./stage2
RUN python -I -m pip install --no-cache-dir --no-build-isolation '.' yara-python==4.5.4
COPY detection /opt/detection
USER 65534:65534
WORKDIR /tmp
CMD ["sh", "-c", "ls /usr/local/bin | grep ^pavin-"]
