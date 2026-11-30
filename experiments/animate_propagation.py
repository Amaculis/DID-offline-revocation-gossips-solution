"""
Animated real-life example: one credential is revoked and we watch how each strategy
spreads that fact through a small network of verifiers.

Scenario: a festival where ticket scanners (verifiers) have patchy mobile coverage.
A stolen ticket is revoked at t = 10 min.

  * orange/red node  = scanner that does NOT know yet (would still accept the ticket)
  * green node       = scanner that knows the ticket is revoked
  * square           = "dead" scanner with no internet at all
  * moving comets    = a transfer that just informed a node
        gold    -> straight from the issuer (pull / push / seed refresh)
        cyan    -> gossip from a neighbouring scanner
        magenta -> carried by a visitor presenting their ticket

The sources are recorded from the real simulation classes (sim/strategies), not guessed.

    python experiments/animate_propagation.py
    python experiments/animate_propagation.py --nodes 80 --hours 12 --output docs/img/propagation.gif
"""
from __future__ import annotations

import argparse
import os
import random
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
import numpy as np
import simpy
from matplotlib.collections import LineCollection
from matplotlib.colors import to_rgb
from PIL import Image

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sim.common.issuer import Issuer
from sim.common.network import assign_dead_nodes, assign_initial_states, build_graph
from sim.strategies.holder_gossip import HolderGossipNode, HolderNode
from sim.strategies.pull import PullNode
from sim.strategies.push import PushNode
from sim.strategies.push_holder_gossip import PushHolderGossipNode, PushHolderNode

# ── Look ──────────────────────────────────────────────────────────────────────
BG = "#0B1020"
PANEL = "#111833"
TEXT = "#E6EAF5"
MUTED = "#7F8BAA"
EDGE = "#26304F"
BLIND = "#FF6B4A"
KNOWS = "#34D399"
SRC_COLOR = {"issuer": "#F5C451", "gossip": "#4FD1E8", "holder": "#E879F9"}
SRC_LABEL = {"issuer": "from issuer", "gossip": "gossip from neighbour", "holder": "carried by a visitor"}

TITLES = {
    "PULL": ("PULL", "scanner polls the issuer"),
    "PUSH": ("PUSH", "issuer notifies online scanners"),
    "GOSSIP": ("GOSSIP + visitors", "scanners and visitors share lists"),
    "MIXED": ("MIXED", "push + gossip + visitors"),
}
REVOKE_AT = 600  # seconds
SUBFRAMES = 3  # animation frames between two simulation samples


# ── Simulation ────────────────────────────────────────────────────────────────
def build_scenario(strategy: str, n: int, seed: int):
    rng = random.Random(seed)
    env = simpy.Environment()
    issuer = Issuer(env, revocation_rate=1e-12, ttl=4 * 3600, num_credentials=n * 10,
                    rng=random.Random(rng.randint(0, 2**31)))

    graph = build_graph(n, seed=seed)
    dead = assign_dead_nodes(n, 0.3, rng)
    online = assign_initial_states(n, 0.4, rng, dead_nodes=dead)
    mean_on, mean_off = 1800, 7200
    n_seeds = max(1, int(n * 0.05))

    def node_rng():
        return random.Random(rng.randint(0, 2**31))

    common = dict(env=env, issuer=issuer, mean_online_duration=mean_on, mean_offline_duration=mean_off)
    verifiers = []
    for vid in range(n):
        kw = dict(common, node_id=vid, is_online=online[vid], rng=node_rng(), is_dead=vid in dead)
        if strategy == "PULL":
            node = PullNode(**kw)
            node.awareness_times = {}
        elif strategy == "PUSH":
            node = PushNode(**kw)
            issuer.register(node)
        elif strategy == "GOSSIP":
            node = HolderGossipNode(**kw, contact_rate=1 / 600, is_seed=vid < n_seeds)
        else:
            node = PushHolderGossipNode(**kw, contact_rate=1 / 600, is_seed=vid < n_seeds)
            issuer.register(node)
        verifiers.append(node)

    if strategy in ("GOSSIP", "MIXED"):
        for vid, v in enumerate(verifiers):
            v.peers = [verifiers[nbr] for nbr in graph.neighbors(vid)]
        holder_cls = HolderNode if strategy == "GOSSIP" else PushHolderNode
        for hid in range(n // 2):  # festival visitors carrying their tickets around
            h = holder_cls(node_id=n + hid, env=env, issuer=issuer, is_online=rng.random() > 0.4,
                           rng=node_rng(), mean_online_duration=mean_on, mean_offline_duration=mean_off,
                           mean_presentation_interval=3600, is_dead=False)
            h.verifiers = rng.sample(verifiers, min(6, n))

    def revoke():
        yield env.timeout(REVOKE_AT)
        issuer._do_revoke()

    env.process(revoke())
    return env, verifiers, issuer, graph, dead


def knows(node, cred_id) -> bool:
    return node.cached_list is not None and cred_id in node.cached_list.revoked_ids


def _issuer_wrapper(orig, vid, last):
    def wrapper(*a):
        last[vid] = ("issuer", None)
        return orig(*a)
    return wrapper


def instrument(verifiers, issuer):
    """Wrap delivery methods so we remember who handed each node its latest list."""
    last: dict[int, tuple[str, int | None]] = {}

    def cred():
        return issuer.revocation_log[0].credential_id if issuer.revocation_log else None

    def carries(lst):
        c = cred()
        return c is not None and lst is not None and c in lst.revoked_ids

    for v in verifiers:
        vid = v.node_id

        if hasattr(v, "_transfer_to"):
            orig = v._transfer_to

            def gossip_wrapper(peer, _o=orig, _s=vid):
                if carries(getattr(peer, "cached_list", None)) or carries(verifiers[_s].cached_list):
                    last[peer.node_id] = ("gossip", _s)
                _o(peer)
            v._transfer_to = gossip_wrapper

        for name in ("receive_push", "_fetch", "_fetch_from_issuer"):
            if hasattr(v, name):
                setattr(v, name, _issuer_wrapper(getattr(v, name), vid, last))

        if hasattr(v, "receive_holder_list"):
            def holder_wrapper(lst, _o=v.receive_holder_list, _v=vid):
                if carries(lst):
                    last[_v] = ("holder", None)
                return _o(lst)
            v.receive_holder_list = holder_wrapper
    return last


def collect(strategy: str, n: int, hours: float, step: int, seed: int):
    env, verifiers, issuer, graph, dead = build_scenario(strategy, n, seed)
    last = instrument(verifiers, issuer)
    states, events = [], []
    prev = [False] * n
    for t in range(0, int(hours * 3600) + 1, step):
        env.run(until=max(t, 1))
        c = issuer.revocation_log[0].credential_id if issuer.revocation_log else None
        cur = [c is not None and knows(v, c) for v in verifiers]
        ev = [(i, *last.get(i, ("issuer", None))) for i in range(n) if cur[i] and not prev[i]]
        states.append(cur)
        events.append(ev)
        prev = cur
    return states, events, graph, dead


# ── Drawing helpers ───────────────────────────────────────────────────────────
def blend(c1, c2, p):
    a, b = np.array(to_rgb(c1)), np.array(to_rgb(c2))
    return tuple(a + (b - a) * p)


def smooth(p):
    return p * p * (3 - 2 * p)


def glow(ax, xy, color, size, alpha=1.0, marker="o"):
    """Soft halo: a few translucent, larger copies below the node itself."""
    for mult, a in ((5.0, 0.05), (3.2, 0.09), (2.0, 0.16)):
        ax.scatter(*xy.T, s=size * mult, c=[color] if isinstance(color, tuple) else color,
                   alpha=a * alpha, marker=marker, linewidths=0, zorder=2)


def draw_panel(ax, strat, graph, pos, issuer_xy, dead, states, events, f, p, step, n, history):
    ax.set_facecolor(PANEL)
    ax.set_xlim(-1.3, 1.3)
    ax.set_ylim(-1.75, 1.6)
    ax.set_aspect("equal")
    ax.axis("off")
    for s in ax.spines.values():
        s.set_visible(False)

    segs = [(pos[u], pos[v]) for u, v in graph.edges()]
    ax.add_collection(LineCollection(segs, colors=EDGE, linewidths=0.6, zorder=1))

    cur_state = states[f]
    new = {i: (k, s) for i, k, s in events[f]} if f > 0 and p < 1 else {}
    # nodes informed before this interval are fully green; new ones blend in as the comet lands
    colors = []
    for i in range(n):
        if cur_state[i] and i not in new:
            colors.append(to_rgb(KNOWS))
        elif i in new:
            colors.append(blend(BLIND, KNOWS, smooth(max(0.0, (p - 0.55) / 0.45))))
        else:
            colors.append(to_rgb(BLIND))
    colors = np.array(colors)

    # transfer comets and landing rings
    for i, (kind, src) in new.items():
        col = SRC_COLOR[kind]
        a_xy = issuer_xy if (kind == "issuer" or src is None) else pos[src]
        b_xy = pos[i]
        if kind == "holder":
            a_xy = b_xy + np.array([0.0, -0.22])
        if kind != "holder":
            ax.plot(*zip(a_xy, b_xy), color=col, lw=1.4, alpha=0.55 * (1 - p) + 0.15, zorder=3)
        q = smooth(min(1.0, p / 0.55))
        head = a_xy + (b_xy - a_xy) * q
        tail = a_xy + (b_xy - a_xy) * max(0.0, q - 0.28)
        ax.plot(*zip(tail, head), color=col, lw=3, alpha=0.9, solid_capstyle="round", zorder=5)
        ax.scatter(*head, s=60, c=[col], zorder=6, linewidths=0)
        if p > 0.55:
            r = (p - 0.55) / 0.45
            ax.scatter(*b_xy, s=120 + 1700 * r, facecolors="none", edgecolors=[col],
                       linewidths=2.0 * (1 - r) + 0.3, alpha=1 - r, zorder=6)

    # issuer star
    ax.scatter(*issuer_xy, s=900, c=[SRC_COLOR["issuer"]], alpha=0.10, linewidths=0, zorder=2)
    ax.scatter(*issuer_xy, s=240, c=[SRC_COLOR["issuer"]], marker="*", edgecolors=BG, linewidths=0.8, zorder=7)
    ax.text(issuer_xy[0] + 0.1, issuer_xy[1] + 0.02, "issuer", color=SRC_COLOR["issuer"], fontsize=7.5,
            va="center", ha="left", zorder=7)

    # nodes
    alive = np.array([i for i in range(n) if i not in dead])
    dead_a = np.array(sorted(dead), dtype=int)
    for idx, marker in ((alive, "o"), (dead_a, "s")):
        if len(idx) == 0:
            continue
        xy = np.array([pos[i] for i in idx])
        glow(ax, xy, colors[idx], 70, marker=marker)
        ax.scatter(*xy.T, s=70, c=colors[idx], marker=marker, edgecolors=BG, linewidths=1.0, zorder=4)

    landed = smooth(max(0.0, (p - 0.55) / 0.45)) > 0.5
    informed = sum(cur_state) - (0 if landed else len(new))
    ax.text(0.03, 1.075, TITLES[strat][0], transform=ax.transAxes, color=TEXT, fontsize=13,
            fontweight="bold", va="bottom")
    ax.text(0.03, 1.01, TITLES[strat][1], transform=ax.transAxes, color=MUTED, fontsize=8.5, va="bottom")
    ax.text(0.97, 1.02, f"{informed / n:.0%}", transform=ax.transAxes, color=KNOWS, fontsize=18,
            fontweight="bold", va="bottom", ha="right")

    # coverage sparkline
    sp = ax.inset_axes([0.06, 0.015, 0.88, 0.13])
    sp.set_facecolor("none")
    xs = [k * step / 3600 for k in range(len(states))]
    ys = [sum(s) / n for s in states]
    sp.plot(xs, ys, color=EDGE, lw=1.2)
    cut = f + (p if p < 1 else 0)
    xcur = cut * step / 3600
    yfull = np.interp(cut, range(len(states)), ys)
    xs_done = [x for x in xs if x <= xcur] + [xcur]
    ys_done = [y for x, y in zip(xs, ys) if x <= xcur] + [yfull]
    sp.fill_between(xs_done, ys_done, color=KNOWS, alpha=0.20, linewidth=0)
    sp.plot(xs_done, ys_done, color=KNOWS, lw=2)
    sp.scatter([xcur], [yfull], s=22, c=[KNOWS], zorder=5)
    sp.set_xlim(0, xs[-1])
    sp.set_ylim(0, 1.05)
    sp.set_yticks([0, 1])
    sp.set_yticklabels(["0", "100%"], fontsize=6.5, color=MUTED)
    sp.set_xticks([0, xs[-1] / 2, xs[-1]])
    sp.set_xticklabels(["0h", f"{xs[-1] / 2:g}h", f"{xs[-1]:g}h"], fontsize=6.5, color=MUTED)
    sp.tick_params(length=0, pad=2)
    for s in sp.spines.values():
        s.set_visible(False)
    sp.axhline(1.0, color=EDGE, lw=0.6, ls=":")


def render(all_data, graph, dead, hours, step, out_path, fps):
    n = graph.number_of_nodes()
    raw = nx.spring_layout(graph, seed=7, k=0.3, iterations=300)
    xy = np.array([raw[i] for i in range(n)])
    xy = xy - np.median(xy, axis=0)
    xy = np.clip(xy / (np.percentile(np.abs(xy), 88) * 1.15), -1.15, 1.15)
    pos = {i: xy[i] for i in range(n)}
    issuer_xy = np.array([0.0, 1.42])

    strategies = list(all_data)
    n_samples = len(next(iter(all_data.values()))[0])
    plan = [(f, k / SUBFRAMES) for f in range(1, n_samples) for k in range(1, SUBFRAMES + 1)]
    plan = [(0, 1.0)] * 3 + plan
    hold = 14

    imgs = []
    for fi, (f, p) in enumerate(plan + [plan[-1]] * hold):
        fig, axes = plt.subplots(2, 2, figsize=(9.2, 9.9), dpi=80, facecolor=BG)
        for ax, strat in zip(axes.flat, strategies):
            states, events = all_data[strat]
            draw_panel(ax, strat, graph, pos, issuer_xy, dead, states, events, f, p, step, n, None)

        t = int((f - 1 + p) * step) if f > 0 else 0
        t = max(t, 0)
        revoked = t >= REVOKE_AT
        head = "Stolen ticket revoked at 00:10" if revoked else "Waiting for a revocation…"
        fig.text(0.5, 0.968, head, color=TEXT, fontsize=16, fontweight="bold", ha="center")
        fig.text(0.5, 0.940, f"festival clock  {t // 3600:02d}:{(t % 3600) // 60:02d}   ·   "
                             "red = still accepts the ticket   ·   green = knows it is revoked",
                 color=MUTED, fontsize=9.5, ha="center")

        # legend
        x0 = 0.15
        for kind in ("issuer", "gossip", "holder"):
            fig.text(x0, 0.018, "●", color=SRC_COLOR[kind], fontsize=13, ha="left", va="center")
            fig.text(x0 + 0.022, 0.018, SRC_LABEL[kind], color=MUTED, fontsize=8.5, ha="left", va="center")
            x0 += 0.25
        fig.text(0.985, 0.018, "■ no internet", color=MUTED, fontsize=8.5, ha="right", va="center")
        fig.subplots_adjust(left=0.02, right=0.98, top=0.89, bottom=0.04, wspace=0.04, hspace=0.2)
        fig.canvas.draw()
        imgs.append(Image.fromarray(np.asarray(fig.canvas.buffer_rgba())[..., :3].copy()))
        plt.close(fig)

    # one shared palette for all frames -> no colour flicker in the dark gradients
    probe = [imgs[i] for i in np.linspace(0, len(imgs) - 1, 8, dtype=int)]
    sheet = Image.new("RGB", (probe[0].width, probe[0].height * len(probe)))
    for i, im in enumerate(probe):
        sheet.paste(im, (0, i * im.height))
    base = sheet.quantize(colors=216, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
    flat = list(base.getpalette()[: 216 * 3])
    # pin the accent colours (and their fades over the panel background) so they never get merged away
    for c in [*SRC_COLOR.values(), KNOWS, BLIND, TEXT, MUTED]:
        for a in (1.0, 0.75, 0.5, 0.3, 0.15):
            flat += [int(255 * v) for v in blend(PANEL, c, a)]
    flat += [0] * (768 - len(flat))
    pal = Image.new("P", (1, 1))
    pal.putpalette(flat[:768])
    frames = [im.quantize(palette=pal, dither=Image.Dither.NONE) for im in imgs]

    durations = [int(1000 / fps)] * len(frames)
    durations[-1] = 3500
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    frames[0].save(out_path, save_all=True, append_images=frames[1:], duration=durations,
                   loop=0, optimize=False, disposal=1)
    print(f"Saved -> {out_path}  ({len(frames)} frames, {os.path.getsize(out_path) / 1e6:.1f} MB)")


def main():
    ap = argparse.ArgumentParser(description="Animate revocation propagation for each strategy")
    ap.add_argument("--nodes", type=int, default=60)
    ap.add_argument("--hours", type=float, default=12)
    ap.add_argument("--step", type=int, default=1200, help="simulated seconds between samples")
    ap.add_argument("--fps", type=int, default=10)
    ap.add_argument("--seed", type=int, default=3)
    ap.add_argument("--output", default="docs/img/propagation.gif")
    args = ap.parse_args()

    data, graph, dead = {}, None, None
    for strat in TITLES:
        print(f"Simulating {strat} ...")
        states, events, graph, dead = collect(strat, args.nodes, args.hours, args.step, args.seed)
        data[strat] = (states, events)
    render(data, graph, dead, args.hours, args.step, args.output, args.fps)


if __name__ == "__main__":
    main()
