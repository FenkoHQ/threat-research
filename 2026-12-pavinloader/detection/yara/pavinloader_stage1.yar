import "pe"

rule PavinLoader_Stage1_MSBuildTask_Loader
{
    meta:
        description = "PavinLoader stage 1: trojanized .NET library that adds an MSBuild ITask, resolves Win32 APIs by hash through a manual export walk, and runs a bootstrap VM that decodes an embedded assembly"
        author = "Fenko"
        date = "2026-11-30"
        reference = "https://fenko.nz/intel/pavinloader-bootstrap-vm/"
        rebus_sha256 = "9aa2f6dd84846ce54ad64c3a01eb8b0351b814a46bfaf7564afaacc40fe1e865"
        phonenumbers_sha256 = "a53311077a63b1799c8741a490f3dcc5590ea44aea2afd52a7d5c4e0f60c853b"

    strings:
        // MSBuild inline-task entry
        $msb1 = "Microsoft.Build.Framework" ascii
        $msb2 = "IBuildEngine" ascii
        $msb3 = "ITaskHost" ascii
        // API hashing and native calls from managed code
        $api1 = "GetDelegateForFunctionPointer" ascii
        $api2 = "ProcessModuleCollection" ascii
        $api3 = "get_BaseAddress" ascii
        $api4 = "ReadInt16" ascii
        $api5 = "ReadInt32" ascii
        // payload handling
        $res1 = "GetManifestResourceStream" ascii
        $res2 = "HandleProcessCorruptedStateExceptionsAttribute" ascii
        // the VM's handler table: Action[256]
        $vm1 = { 20 00 01 00 00 8D ?? ?? ?? (01|02) }   // ldc.i4 256; newarr <Action>

    condition:
        uint16(0) == 0x5A4D
        and pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].virtual_address != 0
        and filesize > 2MB
        and all of ($msb*)
        and $api1 and 2 of ($api2, $api3, $api4, $api5)
        and $res1 and $res2
        and $vm1
}

rule PavinLoader_Stage1_Rebus_Resources
{
    meta:
        description = "PavinLoader stage 1, Rebus.dll branch: trojanized Rebus 3.1.5 that references Microsoft.Build.Framework and carries random-suffix resources"
        author = "Fenko"
        date = "2026-11-30"
        rebus_sha256 = "9aa2f6dd84846ce54ad64c3a01eb8b0351b814a46bfaf7564afaacc40fe1e865"

    strings:
        $asm = "Rebus" ascii
        $msb = "Microsoft.Build.Framework" ascii
        $r1 = /Rebus\.(Config|Layout|Runtime|Resources)\.[a-z]{5,10}\x00/ ascii

    condition:
        uint16(0) == 0x5A4D and filesize > 10MB and $asm and $msb and #r1 >= 3
}
