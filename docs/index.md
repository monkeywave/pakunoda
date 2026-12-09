# Pakunoda

Pakunoda builds a Volatility 3 profile (ISF JSON) for a Linux kernel it has never
seen, straight from a raw memory image. It needs no `vmlinux`, no debug package and
no matching profile on disk. Instead it reads the metadata the kernel embeds about
itself: the BTF type information, the kallsyms symbol table and the
`linux_banner` string. When BTF or kallsyms is missing, it falls back to the
kernel's vmcoreinfo note, to layouts recovered from the image, or to a donor
profile of the same or a closely matching build.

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

    Install Pakunoda, build a profile and run Volatility 3 on it.

    [Quickstart](usage/quickstart.md)

-   **Understand it**

    ---

    Where BTF, kallsyms and the banner live, and what happens when they are absent.

    [How it works](how-it-works/index.md)

-   **Build on it**

    ---

    Call the pipeline and its individual probes from Python.

    [Library](library/index.md)

</div>

## Paper and supplementary material

See the [paper and supplementary material](paper.md) for the citation and the list of Zenodo records.
