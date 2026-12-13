# Recovered fields

For kernels without BTF, this section documents each structure member that leg A recovers. A
separate page covers the size of `task_struct`.

The function `expected_field_pages()` in
[`docs/_tools/inventory.py`](https://github.com/monkeywave/pakunoda/blob/main/docs/_tools/inventory.py)
builds the inventory from three sources. It includes every member claimed by `ANCHOR_RULES` in
[`recovery/layout/rules.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/rules.py),
with a separate entry for each name in an ordinal set. The other entries come from the
population pins in
[`recovery/layout/population.py`](https://github.com/monkeywave/pakunoda/blob/main/src/pakunoda/recovery/layout/population.py)
and the size of `task_struct`, denoted by `task_struct.__size`.

The documentation tests verify that every field in the inventory has a page and that each page
names a field in the inventory. Leg B can also identify members outside this set, such as
`task_struct.exit_state`. The generated [accessor members](../reference/accessor-members.md)
table lists all members that its model can identify.

Read the columns as follows.

- **Recovered by** identifies the leg that first claims the field.
  [Leg B](../leg-b-code-offsets.md) can recover many of the same members from kernel code. If
  both legs agree, the [merge](../index.md#the-merge-rule) retains the tier assigned by leg A.
  If they disagree, Pakunoda drops the member. A claim from leg B alone retains the `CODE` tier.
- **Tier** identifies the `LayoutTier` of the accepted claim (see [tiers](../index.md#tiers)).
  Pakunoda assigns `EXACT` to `task_struct.group_leader` if the kthreadd hop or the task ring
  confirms it. With only the counted fallback, the tier is `ORDINAL`. Both parent pointers
  always have the `ORDINAL` tier. If another symbol follows `init_task` within the window cap,
  the distance to that symbol in kallsyms gives a `BOUND` on the size. Otherwise, if the
  population leg runs, it uses the
  [allocation stride](../../reference/glossary.md#allocation-stride) at the `POPULATION` tier.
- **Emitted to the ISF** indicates whether Pakunoda writes the field to the profile or retains
  it only in the run metadata. The profile includes the `task_struct` members that the emitter
  can type, the `cred` IDs and the size (see
  [what reaches the ISF](../index.md#what-reaches-the-isf)).

Some members exist only in certain kernel versions. The
[anchor rules](../reference/anchor-rules.md) table gives the corresponding `since` and `until`
limits.

## `task_struct`

| Field | Recovered by | Tier | Emitted to the ISF |
|---|---|---|---|
| [`task_struct.__size`](task_struct.__size.md) | [A: anchors](../leg-a-anchors.md) (bound) or [A: population](../leg-a-population.md) (stride) | BOUND or POPULATION | yes |
| [`task_struct.active_mm`](task_struct.active_mm.md) | [A: population](../leg-a-population.md) | POPULATION | yes |
| [`task_struct.cgroups`](task_struct.cgroups.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`task_struct.children`](task_struct.children.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`task_struct.comm`](task_struct.comm.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.cred`](task_struct.cred.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | yes |
| [`task_struct.files`](task_struct.files.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.flags`](task_struct.flags.md) | [A: population](../leg-a-population.md) | POPULATION | yes |
| [`task_struct.fs`](task_struct.fs.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.group_leader`](task_struct.group_leader.md) | [A: anchors](../leg-a-anchors.md) | EXACT or ORDINAL | yes |
| [`task_struct.mm`](task_struct.mm.md) | [A: population](../leg-a-population.md) | POPULATION | yes |
| [`task_struct.nsproxy`](task_struct.nsproxy.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.parent`](task_struct.parent.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | yes |
| [`task_struct.pid`](task_struct.pid.md) | [A: population](../leg-a-population.md) | POPULATION | yes |
| [`task_struct.pids`](task_struct.pids.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | no |
| [`task_struct.ptrace_entry`](task_struct.ptrace_entry.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | yes |
| [`task_struct.ptraced`](task_struct.ptraced.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | yes |
| [`task_struct.real_cred`](task_struct.real_cred.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | no |
| [`task_struct.real_parent`](task_struct.real_parent.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | yes |
| [`task_struct.sched_class`](task_struct.sched_class.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`task_struct.sched_task_group`](task_struct.sched_task_group.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`task_struct.sibling`](task_struct.sibling.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`task_struct.sighand`](task_struct.sighand.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.signal`](task_struct.signal.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.stack`](task_struct.stack.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.tasks`](task_struct.tasks.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |
| [`task_struct.tgid`](task_struct.tgid.md) | [A: population](../leg-a-population.md) | POPULATION | yes |
| [`task_struct.thread_pid`](task_struct.thread_pid.md) | [A: anchors](../leg-a-anchors.md) | EXACT | yes |

## `mm_struct`

| Field | Recovered by | Tier | Emitted to the ISF |
|---|---|---|---|
| [`mm_struct.brk`](mm_struct.brk.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`mm_struct.end_code`](mm_struct.end_code.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`mm_struct.end_data`](mm_struct.end_data.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`mm_struct.mmlist`](mm_struct.mmlist.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | no |
| [`mm_struct.owner`](mm_struct.owner.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`mm_struct.pgd`](mm_struct.pgd.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`mm_struct.start_code`](mm_struct.start_code.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`mm_struct.user_ns`](mm_struct.user_ns.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |

## `cred`

| Field | Recovered by | Tier | Emitted to the ISF |
|---|---|---|---|
| [`cred.egid`](cred.egid.md) | [A: population](../leg-a-population.md) | ORDINAL | yes |
| [`cred.euid`](cred.euid.md) | [A: population](../leg-a-population.md) | ORDINAL | yes |
| [`cred.fsgid`](cred.fsgid.md) | [A: population](../leg-a-population.md) | ORDINAL | yes |
| [`cred.fsuid`](cred.fsuid.md) | [A: population](../leg-a-population.md) | ORDINAL | yes |
| [`cred.gid`](cred.gid.md) | [A: population](../leg-a-population.md) | POPULATION | yes |
| [`cred.group_info`](cred.group_info.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`cred.sgid`](cred.sgid.md) | [A: population](../leg-a-population.md) | ORDINAL | yes |
| [`cred.suid`](cred.suid.md) | [A: population](../leg-a-population.md) | ORDINAL | yes |
| [`cred.uid`](cred.uid.md) | [A: population](../leg-a-population.md) | POPULATION | yes |
| [`cred.user`](cred.user.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`cred.user_ns`](cred.user_ns.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |

## `nsproxy`

| Field | Recovered by | Tier | Emitted to the ISF |
|---|---|---|---|
| [`nsproxy.cgroup_ns`](nsproxy.cgroup_ns.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`nsproxy.ipc_ns`](nsproxy.ipc_ns.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`nsproxy.net_ns`](nsproxy.net_ns.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`nsproxy.pid_ns`](nsproxy.pid_ns.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`nsproxy.pid_ns_for_children`](nsproxy.pid_ns_for_children.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`nsproxy.time_ns`](nsproxy.time_ns.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | no |
| [`nsproxy.time_ns_for_children`](nsproxy.time_ns_for_children.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | no |
| [`nsproxy.uts_ns`](nsproxy.uts_ns.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |

## `pid`

| Field | Recovered by | Tier | Emitted to the ISF |
|---|---|---|---|
| [`pid.numbers`](pid.numbers.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |

## `files_struct`

| Field | Recovered by | Tier | Emitted to the ISF |
|---|---|---|---|
| [`files_struct.fd_array`](files_struct.fd_array.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | no |
| [`files_struct.fdt`](files_struct.fdt.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |
| [`files_struct.fdtab`](files_struct.fdtab.md) | [A: anchors](../leg-a-anchors.md) | EXACT | no |

## `fdtable`

| Field | Recovered by | Tier | Emitted to the ISF |
|---|---|---|---|
| [`fdtable.fd`](fdtable.fd.md) | [A: anchors](../leg-a-anchors.md) | ORDINAL | no |

## Related pages

- [Layouts without BTF](../index.md)
- [Leg A: static anchors](../leg-a-anchors.md) and [Leg A: population](../leg-a-population.md)
- [Anchor rules](../reference/anchor-rules.md)
- [Kernel regimes](../../how-it-works/regimes.md)
