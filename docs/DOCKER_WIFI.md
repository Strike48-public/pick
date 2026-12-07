# Accessing Wi-Fi in Docker

## The short answer

**Use Linux.** Wi-Fi capture, monitoring, and injection only work in Docker on a Linux computer. On macOS and Windows, Docker cannot reach your Wi-Fi card at all — so none of the Wi-Fi work can be done there.

That's not a permission you can turn on. It's how those operating systems are built.

## Why

On a Linux computer, Docker runs directly on the machine and can see the Wi-Fi card.

On macOS and Windows, Docker doesn't run on the computer itself. It runs inside a small virtual machine sitting on top of your computer. That virtual machine has its own fake network and **cannot see your real Wi-Fi card**. There's no switch that changes this. It's the same whether you "give it permission" or not.

So on macOS and Windows, the container can only see ordinary internet traffic that flows through Docker's own network — never the Wi-Fi signal itself.

## What works where

> Only the first three rows are Wi-Fi work. The last row is unrelated to Wi-Fi.

| What you want to do with Wi-Fi | In Docker on Linux | In Docker on macOS / Windows |
|---|---|---|
| **Capture** the raw Wi-Fi signal | ✅ Works | ❌ Can't reach the Wi-Fi card |
| **Monitor** — see every Wi-Fi signal nearby | ✅ Works | ❌ Can't reach the Wi-Fi card |
| **Inject** — send your own signals / interfere | ✅ Works | ❌ Can't reach the Wi-Fi card |
| Ordinary (non-Wi-Fi) internet traffic through Docker | ✅ | ✅ — **not** the Wi-Fi signal |

The last row is the one trap: on macOS and Windows you *can* capture regular internet traffic that flows through Docker, which can look like "Wi-Fi capture" at a glance. It isn't — it has nothing to do with the Wi-Fi signal or the Wi-Fi card, and it doesn't help with any of the Wi-Fi work above.

## What to do

**If you're on Linux** — this is the right platform. Run the container with access to the network and Wi-Fi permissions. A typical command — replace `<image>` with a Wi-Fi-tool image that does capture, monitor, and inject (for example a bettercap or Kali image):

```bash
docker run --network host --cap-add=NET_ADMIN --cap-add=NET_RAW <image>
```

- `--network host` — lets the container see the same network as the computer, including the Wi-Fi card.
- `NET_ADMIN` — lets it put the Wi-Fi into "monitor" mode.
- `NET_RAW` — lets it capture the raw signal.

> If this fails with a permission error, add `--privileged`, or check that NetworkManager isn't controlling the Wi-Fi card.

One condition: **the Wi-Fi card itself must support monitor mode.** Some cards (many laptop cards, especially Intel) can't. If the card can't do it, no permission on the computer will make it work — you'd need a different card (often a USB Wi-Fi card).

**If you're on macOS or Windows** — don't try to make Docker do the Wi-Fi work; it can't. There's no working way to do Wi-Fi capture, monitor, or injection on a Mac or Windows machine, in Docker or not. Use a Linux computer (a Linux machine, a Linux virtual machine, or a Linux-based device) — that's where this whole setup is meant to run.

## In one line

Wi-Fi capture, monitor, and inject in Docker work **only on Linux**. macOS and Windows run Docker in a virtual machine that can't see the Wi-Fi card, so none of the Wi-Fi work can be done there — use a Linux computer.
