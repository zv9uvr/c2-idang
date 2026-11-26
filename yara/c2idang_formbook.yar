import "pe"

/*
  C2 IDAng - FormBook/XLoader (SemaphoreLine loader campaign) YARA rules
  Author: Kim Nayeon (김나연)
  Reference sample: 786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a
  Rules:
    A1  Disk - campaign identification via the disguise app (SemaphoreLine)
    A2  Disk - .NET bitmap-pixel loader technique (generic)
    B1  Memory dump - layer-2 native loader, build-specific constants
    B2  Memory dump - layer-2 native loader, structure (generic candidate)
    C1  Memory - reconstructed payload (stage 5), build-specific key constants
    C2  Memory - reconstructed payload (stage 5), egg handling and key-table structure (generic candidate)
*/

rule C2IDAng_A1_SemaphoreLine_Loader
{
    meta:
        description = "FormBook/XLoader .NET loader disguised as 'SemaphoreLine' optical telegraph simulator"
        author = "Kim Nayeon (C2 IDAng)"
        stage = "1 (disk)"
        reference_sample = "786169a79bb505773566b041070dee3bb1c6ea67385acfc63ecf989ce701c87a"
    strings:
        $s1 = "SemaphoreLine.Properties.Resources" ascii wide
        $s2 = "Semafor Hatti Optik Telgraf Simulasyonu" ascii wide
        $s3 = "7b4d3f21-9e8a-4c5d-b2a1-8e9f0a1b2c3d" ascii wide nocase
        $s4 = "semaforhatti.yerel" ascii wide
        $s5 = "SemaforHattiSemasi.xsd" ascii wide
        $h1 = "B402546D365823025966F870BBCE3A9DE9134D450FED959D565507ABD5CD1F2A" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and 3 of them
}

rule C2IDAng_A2_DotNet_Bitmap_Pixel_Loader
{
    meta:
        description = ".NET loader that rebuilds an assembly from Bitmap pixels and loads it via AppDomain/Activator (technique-level)"
        author = "Kim Nayeon (C2 IDAng)"
        stage = "1 (disk)"
    strings:
        $net = "mscoree.dll" ascii nocase
        $bmp = "System.Drawing.Bitmap" ascii wide
        $gp  = "GetPixel" ascii
        $ad  = "AppDomain" ascii
        $act = "Activator" ascii
        $ci  = "CreateInstance" ascii
        $gt  = "GetTypes" ascii
        $rm  = "ResourceManager" ascii
        $go  = "GetObject" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and not (pe.characteristics & pe.DLL) and
        $net and $bmp and $gp and $ad and $gt and $rm and $go and ($act or $ci)
}

rule C2IDAng_B1_Stage4_Loader_BuildConstants
{
    meta:
        description = "FormBook/XLoader stage-4 native loader (memory dump) - build-specific key/structure constants"
        author = "Kim Nayeon (C2 IDAng)"
        stage = "2 (memory dump, base 0x400000)"
        note = "string key = tbl ^ 0x274FAF88, key A ^ 0xC65785CC, key B = tbl ^ 0x0BFB13D8, block 0x6B33, body len 0x43000, entry +0x2E120"
    strings:
        $k_str  = { C7 85 ?? ?? ?? ?? 88 AF 4F 27 }
        $k_a    = { C7 85 ?? ?? ?? ?? CC 85 57 C6 }
        $k_b    = { C7 8? ?? ?? 00 00 D8 13 FB 0B }
        $blk    = { 69 ?? 33 6B 00 00 }
        $entry  = { 81 C? 20 E1 02 00 }
        $len    = { C7 45 ?? 00 30 04 00 }
        $stub   = { 0F B6 8C 05 ?? ?? ?? ?? 81 F1 D5 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and 4 of them
}

rule C2IDAng_B2_Stage4_Loader_Structure
{
    meta:
        description = "FormBook/XLoader stage-4 native loader - executable code inside MZ header + XOR-decoded junk stub loop"
        author = "Kim Nayeon (C2 IDAng)"
        stage = "2 (memory dump)"
    strings:
        $mz_stub = { 4D 5A 45 52 E8 00 00 00 00 58 83 E8 09 8B C8 83 C0 3C 8B 00 03 C1 83 C0 }
        $stub    = { 0F B6 8C 05 ?? ?? FF FF 81 F1 ?? 00 00 00 }
    condition:
        $mz_stub at 0 and $stub
}

rule C2IDAng_C1_Stage5_Payload_BuildKeys
{
    meta:
        description = "FormBook/XLoader stage-5 payload (memory) - build-specific key table constants"
        author = "Kim Nayeon (C2 IDAng)"
        stage = "5 (memory, position-independent blob)"
        reference_sha256 = "ca7ad313d0f4cff457c9d1ea766b61c765e694028e22085da6a3c79ac3e55862"
    strings:
        $strkey  = { B8 38 12 20 F0 C7 45 E4 6F 30 92 5B }
        $eggbase = { B8 38 D6 39 9C C7 45 E4 D4 31 0B CF }
        $strxor  = { 80 74 05 E4 4C 40 83 F8 14 72 }
        $cparam  = { C6 85 ?? ?? ?? ?? 3E C7 85 ?? ?? ?? ?? 69 00 00 00 C7 85 ?? ?? ?? ?? 0D 00 00 00 }
    condition:
        3 of them
}

rule C2IDAng_C2_Stage5_Egg_Structure
{
    meta:
        description = "XLoader-style payload - egg-wrapped function decryption (mask XOR, 6-byte eggs, NOP patch) and 5-dword key table builders"
        author = "Kim Nayeon (C2 IDAng)"
        stage = "5 (memory)"
    strings:
        $egg_setup = { 8B 87 ?? ?? 00 00 31 47 ?? 8B 5F ?? 8D 77 ?? 56 C7 87 ?? ?? 00 00 ?? ?? ?? ?? C7 47 ?? 06 00 00 00 81 F3 }
        $egg_nop   = { B8 90 90 90 90 89 01 66 89 41 04 }
        $keytbl    = { B8 ?? ?? ?? ?? C7 45 E4 ?? ?? ?? ?? 31 45 E4 C7 45 E8 ?? ?? ?? ?? 31 45 E8 C7 45 EC ?? ?? ?? ?? 31 45 EC }
    condition:
        $egg_nop and ($egg_setup or #keytbl >= 5)
}
