# Pakunoda

Pakunoda reconstructs a Volatility 3 profile ([ISF](reference/glossary.md#isf) JSON) directly
from a Linux memory image, even for a previously unknown kernel. It requires neither `vmlinux`
nor a debug package. You can also use it without a matching profile on disk.

The kernel stores type information in [BTF](reference/glossary.md#btf), symbol names and
addresses in [kallsyms](reference/glossary.md#kallsyms), and its version string in
[`linux_banner`](reference/glossary.md#banner-linux-banner). Pakunoda reads these artefacts from
the image. If BTF or kallsyms is missing, it can use the kernel's
[vmcoreinfo](reference/glossary.md#vmcoreinfo) note or recover structure layouts from memory. It
can also use a [donor](reference/glossary.md#donor) profile from the same or a closely matching
build.

```mermaid
---
config:
  flowchart: {nodeSpacing: 24, rankSpacing: 28, padding: 6}
  themeVariables: {fontSize: 13px}
---
flowchart LR
    dump["Memory image<br/>(raw, LiME, ELF core, VMware)"] --> pak["pakunoda extract"]
    pak --> isf["ISF profile<br/>(*.isf.json)"]
    isf --> vol["Volatility 3<br/>-s &lt;symbols dir&gt;"]
    dump --> vol
    vol --> out["linux.pslist, linux.lsmod, ..."]
```

<div class="grid cards" markdown>

-   **Use it**

    ---

    Install Pakunoda, build a profile and use it with Volatility 3.

    [Quickstart](usage/quickstart.md)

-   **Understand it**

    ---

    Learn where the kernel stores BTF, kallsyms and the banner, and how Pakunoda proceeds if any
    of them is missing.

    [How it works](how-it-works/index.md)

-   **Build on it**

    ---

    Run the full pipeline or call individual probes from Python.

    [Library](library/index.md)

</div>

## Paper and supplementary material

The [paper and supplementary material](paper.md) page lists the citation and the Zenodo records.
