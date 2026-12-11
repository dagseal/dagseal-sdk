# DagSeal SDK

Prove game results, scores, replays and documents on the **BlockDAG** blockchain (chain 1404) with [DagSeal](https://dagseal.com).
Anyone can later check a record with its code (e.g. `DS-B03F-3EBC-78D6-A50B`) at [dagseal.com](https://dagseal.com), for free.

| Package | For | Wallet needed |
|---|---|---|
| `dagseal` (this npm package) | Node.js 18+ and browsers | No (DagSeal Cloud) |
| `dagseal/wallet` | Your own BlockDAG wallet, needs `ethers` v6 | Yes |
| `addons/dagseal` | Godot 4 | No |
| `unity/DagSealClient.cs` | Unity | No |

## Install

```bash
npm install dagseal
```

## Use (DagSeal Cloud)

```js
const DagSealCloud = require("dagseal");

// Keep the key on your SERVER. Never put it in a game client or a public page.
const ds = DagSealCloud.create({ apiKey: process.env.DAGSEAL_KEY });

const r = await ds.registerResult({
  game: "Race X",
  player: "account-8841",          // a pseudonym or account id — never personal data
  score: { time: 61.204 },
  replay: replayBytes              // optional: only its SHA-256 is sent
});
console.log(r.code, r.link);       // "DS-....", page anyone can open

const v = await DagSealCloud.verify(r.code);   // free, no key
console.log(v.verdict);            // "authentic"
```

Get a studio API key (`dsk_...`) with free trial credit at <https://dagseal.com/games.html>.

## Godot 4

Install **DagSeal** from the AssetLib tab, or copy `addons/dagseal` into your project and enable it in
*Project → Project Settings → Plugins*. Then:

```gdscript
DagSeal.configure("https://cloud.dagseal.com", "dsk_...")   # keep the key on a trusted server/build
DagSeal.result_registered.connect(func(r): print(r.code, r.link))
DagSeal.register_result("Race X", player_id, {"time": 61.204}, "user://replays/last.replay")

# Free check of a code, no key needed:
DagSeal.verified.connect(func(v): print(v.verdict))   # "authentic", "expired", "revoked", "not_found"...
DagSeal.verify("DS-B03F-3EBC-78D6-A50B")
```

## Unity

Copy `unity/DagSealClient.cs` into `Assets/`. See the guide at <https://dagseal.com/sdk/README.md>.

## REST API and full guide

<https://dagseal.com/sdk/README.md>

## Licence

SDK code: Apache License 2.0 (see `LICENSE` and `NOTICE`). The licence does not give permission to use the
DagSeal name or logo. The DagSeal service is subject to <https://dagseal.com/terms>.
Contact: dagseal.doc@gmail.com
