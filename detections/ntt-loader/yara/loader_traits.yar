// EXPERIMENTAL hunting leads. Do not auto-block. Tune on clean samples first.
rule Hunt_InMemory_Loader_Demo_File
{
    meta:
        description = "File scan: PE with loader APIs plus demo shellcode stub or demo strings"
        confidence = "medium for the demo sample, low for generic variants"
    strings:
        $stub   = { FC 48 81 E4 F0 FF FF FF E8 }
        $s1     = "recovered payload" ascii wide nocase
        $s2     = "Meow-meow" ascii wide nocase
        $alloc  = "VirtualAlloc" ascii
        $prot   = "VirtualProtect" ascii
        $thread = "CreateThread" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        ( ($stub and $alloc and ($prot or $thread)) or (1 of ($s*) and $alloc and ($prot or $thread)) )
}

rule Hunt_Shellcode_Stub_Memory
{
    meta:
        description = "Memory scan only; do not run on disk files"
        confidence = "low"
    strings:
        $stub = { FC 48 81 E4 F0 FF FF FF E8 }
        $s2   = "Meow-meow" ascii wide nocase
    condition:
        $stub and $s2
}
