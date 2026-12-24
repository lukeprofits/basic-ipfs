"""
Built-in SHA-512 checksums for Kubo binaries.

Why baked in: if dist.ipfs.tech is compromised, an attacker could swap both
the archive and its `.sha512` companion file. Verifying against a hash that
shipped inside the wheel — installed via signed PyPI metadata — closes that
gap. Versions not in this table are refused outright (fail-closed): fetching
a digest from the same origin as the archive would add no protection.

To populate a new version: ``python scripts/refresh_checksums.py <version>``
"""

# {kubo_version: {platform_key: sha512_hex}}
CHECKSUMS: dict[str, dict[str, str]] = {
    # From the release on GitHub, whose tag is signed; dist.ipfs.tech had no
    # 0.43.2 yet on 2026-12-24 to check it against.
    "v0.43.2": {
        "linux-amd64":  "ff9c6ad1220d1eab0eb77b891c02ef986199a730f4ee0b801fc71713c47a799fa98f25d591f628d79427abc26cf7391d78e38ac5424df031b58833436c7eae94",
        "linux-arm64":  "786fb5d0b81f1cefa5c29bd20d773b1b0352aa35d33c98dc24daac956246c14398b97be3f3510c0578e5d14334a4f9e39f6ecee8b778db072bca98ea7cc938fd",
        "linux-riscv64":"101fc47360a4beab0e46db795c024e643e707bd657e66345f123c791da98a64d6416a43c3f9de3a49cb737b3d3c3cdb7200d3bd94d5023dd3c34eda13c048811",
        "darwin-amd64": "e9ebba690262a242fde4c9fd11dae3231120822633f3cf3d28f58ffa102ba9e048ff7c2503132be8a30b5d0481683ace24790c9cd80dd367b9d8439e149bd276",
        "darwin-arm64": "ff132000696e70395c5075ab5d6ffbbbde34fe9f9f19f2b57b6f0d571fa7535bbc001c6ec5d541bfa2a8a8c02c646d8bc0e8ab39eb84aaff134dda3e338f7d7f",
        "windows-amd64":"febadad25f817686c9edaffd74d7efea0333f6354fb910d8fc8f1949c4f968ad143a5e146a091c519ecbbd1cdf2b77ca008315419c54810e9acab753db8572e5",
    },
    "v0.40.1": {
        "linux-amd64":   "86f9c07bca62d09839e53553df0f81bc306364b1467a459d52f3e4505cc948d196ed0c219c03c667cd681e057bb24bbfc0e0eebf4b83bc64a36a0e9923a60e05",
        "linux-arm64":   "07a52fb63c37ac687ad41bc949f60e16856387d5d33ecf452771b5d992fa4fe2e659f383d267de69cd9755aa5751847aab66247b5cdeeaad7a06b780ece51cb7",
        "linux-riscv64": "49ebe239f38a01b25c02e87c1308ea8298cbe8119cf9bc6c1db3ac9b4340d3b3b2612cf94fd8c2182e9c7287d52f530ab53727cd78597a2398708547bf466aba",
        "darwin-amd64":  "b8becb9d8782a968e4489a60f62bfc2a1fb5638df01488051c2255e2ebc14a9f1666097ba1ceb50f8fe8ca8efc642726bca093f81195d327dd46c1444c0f39ad",
        "darwin-arm64":  "13b6d5dc04e661bfde6b8ba469bcf5b19d9d0062fe8ed50c7aadd8a078f500d0bceee4be7c9bfa476b48c4eb84c246ba083605ed1ed24d16b98e6cd0f09140bb",
        "windows-amd64": "456f8938d7dc64fdd95ac7897af0f15249265bf2d742b6776b883c8534981f2e85e13b00f8d42fce908671e44fee08b810a8afa858f2e649e6fee9c174373591",
    },
}


def known_checksum(version: str, platform_key: str) -> "str | None":
    """Return the baked-in SHA-512 hex, or None if not in the table."""
    return CHECKSUMS.get(version, {}).get(platform_key)
