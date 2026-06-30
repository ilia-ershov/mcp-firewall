The unmodified browser bundle and stylesheet come from [asciinema-player 3.19.0](https://www.npmjs.com/package/asciinema-player/v/3.19.0), distributed under [Apache 2.0](asciinema-player.LICENSE). They are served locally with the demo.

To refresh them, run these commands from the repository root.

```bash
npm install --prefix target/player --no-save asciinema-player@3.19.0
PLAYER=target/player/node_modules/asciinema-player
cp "$PLAYER"/dist/bundle/asciinema-player.{min.js,css} docs/vendor/
cp "$PLAYER"/LICENSE docs/vendor/asciinema-player.LICENSE
```
