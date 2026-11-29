<p align="center"><img src="assets/baristore.svg" width="112" alt="BariStore"></p>

<h1 align="center">BariStore</h1>

<p align="center"><b>An app store for iPhone and iPad that needs no computer.</b><br>
Install, refresh and update sideloaded apps with a free Apple ID.</p>

<p align="center"><a href="https://barismd.github.io/BariStore/">Website</a> ·
<a href="#install">Install</a> ·
<a href="https://github.com/barismd/BariStore/releases/latest">Latest release</a></p>

> [!WARNING]
> **This is the test branch.** Its builds are test builds (prereleases, such as 1.2.2-alpha.1) with fixes that
> are not released yet: try them, and tell us what works. To install the newest test build, paste this line into a
> rootshell tab (quit BariStore first, with ⏻ on its page):
>
> ```sh
> sh -c "$(curl -fsSL https://raw.githubusercontent.com/barismd/BariStore/test/docs/install-test.sh)"
> ```
>
> A test build updates to newer test builds. Back to the released build: the install line [below](#install).

> [!NOTE]
> Apple removed Open Minis, the app BariStore first ran in, from the App Store. BariStore goes on in
> [rootshell](https://apps.apple.com/app/id6755794662). Still on Open Minis?
> [About BariStore on Open Minis](https://github.com/barismd/BariStore/tree/minis#readme).

<p align="center">
<img src="docs/screens/featured.jpg" width="200" alt="Featured">&nbsp;
<img src="docs/screens/app.jpg" width="200" alt="An app">&nbsp;
<img src="docs/screens/my-apps.jpg" width="200" alt="My Apps">
</p>

## Install

**Before you install**, once (iOS 27 or newer):

1. Install [rootshell](https://apps.apple.com/app/id6755794662) and
   [LocalDevVPN](https://apps.apple.com/app/id6755608044) from the App Store.
2. **Developer Mode: On** (Settings › Privacy & Security › Developer Mode, then Restart). Not listed? It appears
   once BariStore starts pairing.
3. **LocalDevVPN:** on Wi-Fi, open it and tap **Connect**.
4. **rootshell › Settings › General:** Location Diary Mode **On**, Terminal Notifications **On**.
5. **rootshell › Settings › Terminal:** Open Links from Programs **On**.
6. **Local Network:** tap **Allow** when rootshell asks.

**Install:** paste this line into rootshell and press Return:

```sh
sh -c "$(curl -fsSL https://barismd.github.io/BariStore/install.sh)"
```

It shows the same list; press Return and the store opens in Safari. Pairing and sign-in follow there.

## Use

> [!TIP]
> **Two Shortcuts make it one tap** ([how to make them](docs/shortcut.md), a minute each):
>
> - **BariStore** on the Home Screen: **Open Local Shell** (rootshell), Command `baristore`. Opens the store in
>   Safari. Optionally **Connect LocalDevVPN** first, so LocalDevVPN needs no tap.
> - **Refresh all**: **Connect LocalDevVPN**, **Wait** 1 second, **Open Local Shell**, Command
>   `baristore refresh`. Renews every app without opening the store.

| Command | |
|---|---|
| `baristore` | Opens the store in Safari. |
| `baristore refresh` | Refreshes all apps, without opening the store. |
| `baristore update` | Updates BariStore. |
| `baristore log` | Prints the log, to share when something goes wrong. |

BariStore runs in its rootshell tab and quits after 3 minutes without use, or with **⏻** on its page.

## What it does

- **No computer, no second device:** pairing, signing and installing happen on the iPhone or iPad itself.
- **None of your 3 app slots:** it runs inside rootshell, an App Store app.
- **Refresh in seconds:** only the profiles are renewed, nothing is signed or uploaded again.
- **JIT with one tap** for emulators and other JIT apps.
- **Sources and updates:** app sources, any IPA from Files, one-tap updates, beta tracks per app.
- **Your App IDs, your icons:** reuse or type App IDs, keep or drop extensions, Increased Memory Limit, any
  picture as an app's icon.
- **LiveContainer:** send an app or an IPA straight into it.
- **iPhone and iPad with one Apple ID:** export the certificate on one, import it on the other.
- **Works with the other tools:** SideStore, AltStore, LiveContainer and StikDebug get the pairing file or the
  certificate.

More: [BariStore Shortcuts](docs/shortcut.md) · [How it works](docs/how-it-works.md) ·
[Test builds](https://github.com/barismd/BariStore/tree/test#readme) (fixes before their release)

MIT licence ([LICENSE](LICENSE)). Not affiliated with Apple.
