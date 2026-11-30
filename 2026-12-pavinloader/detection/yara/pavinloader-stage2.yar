rule PavinLoader_Embedded_Stage2
{
    meta:
        description = "WriterProxy and DepartmentStore stage 2 on disk and in a header-zeroed file test"
        writerproxy_sha256 = "6701b55ab0ce465b52e8b45361f42327dddb09b470a36a3c7a8e981a9e65a868"
        departmentstore_sha256 = "0f6f378089189ed64eeb904f36ff7c0e144b99984a114029e997f8bcbfc8caf9"

    strings:
        $writer_mvid = { 7E 87 9F 8F 9B 15 48 47 B9 37 F7 E3 6F 36 62 EF }
        $writer_rotation = { 05 6A E7 6D EF EF 6D E7 6A 06 07 05 00 02 A3 00 00 A3 02 00 06 08 05 00 00 00 0F 0F 00 00 00 09 0A }
        $writer_key = { 8C 6B 9B 22 53 21 82 C1 E2 EF 10 18 53 D5 77 00 }
        $writer_path = ":4511:>6<:?02;7:89;1<8546;4;:84?;242;?616:>>;>;;>;=6<32=<?536;=>1131091?;>>0" wide

        $department_mvid = { 5D C9 EE AA 3D B3 28 44 86 12 4B E6 37 5D 95 F6 }
        $department_rotation = { 04 6A EC B4 4B 4B B4 EC 6A 05 06 04 00 02 A3 00 00 A3 02 00 05 07 04 00 00 00 0F 0F 00 00 00 08 09 }
        $department_hosts = { 01 00 00 00 0F 0F 00 00 00 02 03 01 00 00 00 00 00 00 00 00 01 00 00 00 17 17 00 00 00 01 00 00 00 06 06 00 00 00 04 03 05 }

    condition:
        3 of ($writer_*) or all of ($department_*)
}
