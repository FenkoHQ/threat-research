# PavinLoader

Tools and detection rules for PavinLoader, a .NET loader that runs as an MSBuild task from a trojanized library. They cover both launch kits: the Inno Setup installer with `PhoneNumbers.dll`, and `Rebus.dll` from the Dropbox kit.

Write-up: [PavinLoader's bootstrap VM and two embedded .NET loaders](https://fenko.nz/intel/pavinloader-bootstrap-vm/).

## Samples

| File | SHA-256 |
|---|---|
| Inno Setup installer | `1c085b021de27fa330804e5add96e38db0dbe8c6c0f40cebc53f9cb196bddaa5` |
| `NovosUpdater.csproj` | `68bbd95b310aa84a8ea40f93025ef72eee3d7b3ed9dd1ee063fcb74b0300d529` |
| `NovosUpdater.exe` (renamed MSBuild) | `3d2b22b6bc51e0918263f4420e6bdf7d982d961b54176c470cac11841d1c9b33` |
| `PhoneNumbers.dll` | `a53311077a63b1799c8741a490f3dcc5590ea44aea2afd52a7d5c4e0f60c853b` |
| `Rebus.dll` | `9aa2f6dd84846ce54ad64c3a01eb8b0351b814a46bfaf7564afaacc40fe1e865` |
| `WriterProxy`, decoded from `Rebus.dll` | `6701b55ab0ce465b52e8b45361f42327dddb09b470a36a3c7a8e981a9e65a868` |
| `DepartmentStore`, decoded from `PhoneNumbers.dll` | `0f6f378089189ed64eeb904f36ff7c0e144b99984a114029e997f8bcbfc8caf9` |

The tools are written for these builds.

## Install

Python 3.11 or later. The devirtualizer needs the .NET 8 SDK.

```sh
cd threat-research/2026-12-pavinloader
TOOLKIT=$(pwd)
python3 -m venv .venv && . .venv/bin/activate
pip install .
dotnet publish stage2/devirt/Extract.csproj -o build/devirt
```

The examples run from a work directory with the installer as `setup.exe.inert` and the Dropbox kit DLL as `Rebus.dll.inert`:

```sh
mkdir -p ~/pavin-work && cd ~/pavin-work
mkdir -p out/installer
```

`docker/Dockerfile` builds an image with everything installed.

## Installer and PhoneNumbers.dll

```sh
python -I -m stage1.inno.extract_inno setup.exe.inert out/installer
python -I -m stage1.phonenumbers out/installer/PhoneNumbers.dll.inert profile
python -I -m stage1.phonenumbers out/installer/PhoneNumbers.dll.inert disasm
python -I -m stage1.phonenumbers out/installer/PhoneNumbers.dll.inert \
  lift --export out/department.inert
```

`extract_inno` writes the three dropped files and prints the setup entries as JSON. `lift` decodes `DepartmentStore`. Other `PhoneNumbers.dll` commands: `config`, `trace` and `inner-disasm`.

## Rebus.dll

```sh
python -I -m stage1.rebus.rebus_profile Rebus.dll.inert
python -I -m stage1.rebus.rebus_unpack Rebus.dll.inert --out out/rebus --disasm
```

The unpacker writes `WriterProxy`, the decoded strings in `report.json` and the bytecode listing in `bytecode.lst`.

`stage1_vm` is the emulator on its own. It reads the resources from an ILSpy export (`dotnet tool install -g ilspycmd --version 9.1.0.7988`):

```sh
ilspycmd -p -o listing Rebus.dll.inert
python -I -m stage1.rebus.stage1_vm listing Rebus.dll.inert --disasm
```

## Metadata and strings

```sh
curl -sSfL -o rebus.3.1.5.nupkg https://api.nuget.org/v3-flatcontainer/rebus/3.1.5/rebus.3.1.5.nupkg
python -I -c "import zipfile; zipfile.ZipFile('rebus.3.1.5.nupkg').extract('lib/NET45/Rebus.dll', 'clean')"

python -I -m stage1.rebus.inventory Rebus.dll.inert
python -I -m stage1.rebus.typediff Rebus.dll.inert clean/lib/NET45/Rebus.dll
python -I -m stage1.rebus.sgk_strings listing/Newtonsoft.Json.Utilities/CachedBuilder8.cs
python -I -m stage1.phonenumbers.inspect_il out/installer/PhoneNumbers.dll.inert DelegatingHandler --list
```

`typediff` lists what the trojanized DLL adds to clean Rebus 3.1.5.

## Devirtualizer

```sh
dotnet $TOOLKIT/build/devirt/Extract.dll out/rebus/stage2_6701b55a.dll.inert out/writer-model.json
python -I -m stage2.devirt.lift out/writer-model.json out/writer-listings
python -I -m stage2.devirt.verify out/writer-listings --model out/writer-model.json

dotnet $TOOLKIT/build/devirt/Extract.dll out/department.inert out/department-model.json
python -I -m stage2.devirt.lift out/department-model.json out/department-listings
```

`lift` writes one listing per virtualized method, plus `summary.json` and TSV indexes. `--match` limits it to matching method names or tokens. `verify` checks the `WriterProxy` listings.

## Configuration

```sh
python -I -m stage2.config.extract out/rebus/stage2_6701b55a.dll.inert \
  --start 2026-11-01 --end 2027-02-28 --output out/writer-config.json
python -I -m stage2.config.verify out/writer-config.json
python -I -m stage2.config.extract out/department.inert --output out/department-config.json
python -I -m stage2.config.verify out/department-config.json
```

The config has the 15 hosts in stored order, the rotation constants, resolvers, request paths, user agents and signing headers. `--start` and `--end` add the hosts selected for each day.

## Detection

```sh
yara $TOOLKIT/detection/yara/pavinloader_stage1.yar out/installer/PhoneNumbers.dll.inert
yara $TOOLKIT/detection/yara/pavinloader-stage2.yar out/department.inert
```

[YARA rules](detection/yara/) for both trojanized DLLs and both embedded assemblies. [Sigma rules](detection/sigma/pavinloader.yml) for the MSBuild launch, DNS lookups and request paths, marked experimental.

## Docs

- [Rebus opcode map](docs/rebus-opcodes.md) ([JSON](stage1/rebus/opcodes.json))
- [PhoneNumbers opcode map](docs/phonenumbers-opcodes.md) ([bootstrap JSON](stage1/phonenumbers/opcodes.json), [DepartmentStore JSON](stage1/phonenumbers/inner-opcodes.json))
- [String tables and book cipher](docs/bootstrap-formats.md)
- [Inno Setup 7 layout](docs/inno-7.md)
- [Per-method VM](docs/inline-vm.md)
- [Host rotation and request signing](docs/rotation-and-signing.md)
- [Detection notes](docs/detection.md)
