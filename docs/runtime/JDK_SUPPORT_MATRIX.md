# OpenVeyra — JDK Support Matrix

> **All 5 LTS upstream OpenJDK GA source pins verified against `https://github.com/openjdk/*` on 2026-12-30.**
> Local `jdk1.8.0_191` and `jdk-17.0.1` are used strictly as **dev/compat fixtures** — never distributed as recommended production OpenVeyra runtimes.

| Java Major | LTS? | Verified Upstream Tag | Verified Peeled Commit SHA | Agent Artifact | Current Build / Artifact Status | Qualification Status |
|---|---|---|---|---|---|---|
| **8** | Yes | `jdk8u514-ga` | `4a152652d752aa0221cc5a5c3438a51a5160e870` | `openveyra-agent-java8` | Pin resolved; `OpenVeyra-jdk8.exe` dev app-image (53.58 MB zip, bundled 41.68 MB `jlink` mgmt runtime) executed locally; source binary build pending Linux/Windows runner | `jtreg`/AQAvit pending; TCK external |
| **11** | Yes | `jdk-11.0.33.1-ga` | `8404542c8c9d0df7eedb7e511f2a02c17585a8b2` | `openveyra-agent-java8` | Pin resolved; source binary build pending Linux/Windows runner | Pending |
| **17** | Yes | `jdk-17.0.21.1-ga` | `10ebaa9a96d18973cfd08ec6828965886945f14f` | `openveyra-agent` | Pin resolved; source binary build pending Linux/Windows runner | Pending |
| **21** | Yes (Default) | `jdk-21.0.13.1-ga` | `7a7090bd432d6e8b4e6106593957513a84e7add4` | `openveyra-agent` | Pin revalidated/upgraded; `OpenVeyra-jdk21.exe` dev app-image (53.58 MB zip, bundled 41.68 MB `jlink` mgmt runtime) executed locally; source binary build pending CI | JFR smoke only; `jtreg`/AQAvit pending |
| **25** | Yes | `jdk-25.0.5.1-ga` | `d748fac9683a445a8d76c40f132a83604df82efb` | `openveyra-agent` | Pin revalidated; Linux x64 pipeline ready; Windows x64 source build pending CI | JFR smoke only; `jtreg`/AQAvit pending |
| **27+** | Tracked | TBD on GA | — | `openveyra-agent` | Tracked (`OV-JDK-005`) | Not started |

**Certification disclaimer:** OpenVeyra does not claim Oracle/OpenJDK TCK certification or independent OpenJDK binary release readiness until native source builds, `jtreg`/AQAvit, and applicable signing/legal gates complete.
