# OpenVeyra — JDK Support Matrix

> **Production rule:** Only current security-patched upstream OpenJDK releases may be promoted as recommended production runtimes. Local `jdk1.8.0_191` on developer machines is for legacy compatibility testing **only**.

| Java Major | LTS? | Role | Upstream Repo | Agent Artifact | Current Build Status (`921481b` + branch) | Qualification Status |
|---|---|---|---|---|---|---|
| **8** | Yes | Legacy support | `openjdk/jdk8u` | `openveyra-agent-java8` | Agent implemented & live-tested on local `8u191` compat only (`OV-JVM-001`); source build pending pin & CI runner (`OV-JDK-002`/`003`) | `jtreg`/AQAvit pending; TCK external |
| **11** | Yes | Legacy LTS | `openjdk/jdk11u` | `openveyra-agent-java8` | Build pipeline not started (`OV-JDK-002`/`003`) | Pending |
| **17** | Yes | LTS | `openjdk/jdk17u` | `openveyra-agent` | Build pipeline not started (`OV-JDK-002`/`003`); Maven compiles with `--release 17` | Pending |
| **21** | Yes | **Initial Default JDK** | `openjdk/jdk21u` (`jdk-21.0.13+9` pinned) | `openveyra-agent` | Linux amd64 pipeline implemented (`OV-JDK-001`); Windows x64 pending (`OV-JDK-003`) | JFR smoke only; `jtreg`/AQAvit pending |
| **25** | Yes | Latest LTS | `openjdk/jdk25u` (`jdk-25.0.5.1+2` pinned) | `openveyra-agent` | Linux amd64 pipeline implemented (`OV-JDK-001`); Windows x64 pending (`OV-JDK-003`) | JFR smoke only; `jtreg`/AQAvit pending |
| **27+** | Tracked | Future release | TBD upon GA | `openveyra-agent` | Tracked (`OV-JDK-005`) | Not started |

**Certification disclaimer:** OpenVeyra does not claim Oracle/OpenJDK TCK certification until official qualification tests are legitimately obtained, executed, and passed.
