# ![Pakunoda](assets/images/pakunoda-light.png#only-light){ width="500" } ![Pakunoda](assets/images/pakunoda-dark.png#only-dark){ width="500" } { #pakunoda }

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

![From a memory image to Volatility 3: Pakunoda locates linux_banner, recovers kallsyms names and BTF types, completes the missing symbols and builds the ISF, whose five sections Volatility 3 loads to analyse the same image](assets/diagrams/overview-pipeline.svg)

`pakunoda extract` works in four phases. It locates the banner, recovers the symbol names from
kallsyms and the types from BTF, completes the symbols that kallsyms omits and builds the ISF.
Volatility 3 then loads the profile with `-s <symbols dir>` and analyses the same image.

<div class="grid cards" markdown>

-   **Use it**

    ---

    Install Pakunoda, build a profile and use it with Volatility 3.

    [Quickstart](usage/quickstart.md) · [Installation](usage/install.md)

-   **Paper and supplementary material**{ #paper-and-supplementary-material }

    ---

    Find the paper citation and the datasets used to evaluate Pakunoda.

    [Citation and datasets](paper.md)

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
