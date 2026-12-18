from __future__ import annotations

COMMON_SECTIONS: set[str] = {
    ".text",
    ".data",
    ".rdata",
    ".rsrc",
    ".reloc",
    ".bss",
    ".idata",
    ".edata",
    ".pdata",
    ".xdata",
    ".tls",
    ".debug",
}

PACKER_SECTIONS: dict[str, str] = {
    "UPX0": "UPX",
    "UPX1": "UPX",
    "UPX2": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".nsp0": "NsPack",
    ".nsp1": "NsPack",
    ".themida": "Themida",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
}

PACKER_EP_SIGNATURES: list[tuple[str, str]] = [
    ("UPX", "60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 83 CD FF EB"),
]

SUSPICIOUS_APIS: dict[str, tuple[str, int, str, str]] = {
    "virtualallocex": ("memory", 6, "Defense Evasion", "Allocates memory in a remote process"),
    "writeprocessmemory": ("injection", 7, "Defense Evasion", "Writes data into another process"),
    "createremotethread": ("injection", 8, "Defense Evasion", "Executes a thread in another process"),
    "getprocaddress": ("dynamic-api", 3, "Discovery", "Resolves exported functions at runtime"),
    "loadlibrarya": ("dynamic-api", 2, "Execution", "Loads a DLL dynamically"),
    "loadlibraryw": ("dynamic-api", 2, "Execution", "Loads a DLL dynamically"),
}

SUSPICIOUS_EXPORTS: dict[str, tuple[int, str, str]] = {
    "dllregisterserver": (2, "Persistence", "Standard COM registration export"),
    "servicemain": (4, "Persistence", "Service entry export"),
}


def lookup_api(name: str) -> tuple[str, int, str, str] | None:
    """Look up an imported API by name (case-insensitive)."""
    return SUSPICIOUS_APIS.get(name.lower())
