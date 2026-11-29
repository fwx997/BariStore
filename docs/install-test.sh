# BariStore's newest test build (a prerelease from the test branch), for
# rootshell. In a rootshell tab:
#   sh -c "$(curl -fsSL https://raw.githubusercontent.com/barismd/BariStore/test/docs/install-test.sh)"
# A test build updates to newer test builds (baristore update, My Apps ›
# Updates). Back to the released build: the install line of the README.
cd ~ || exit 1
# rootshell holds this tab's curl and mkdir while BariStore runs in another tab.
if [ -f .baristore/live ] && [ -f bin/baristore.wasm ]; then
  echo "Quit BariStore first (⏻ on its page), then run this again."
  exit 1
fi
[ -d bin ] || mkdir bin
[ -d .baristore ] || mkdir .baristore
echo "Downloading BariStore's newest test build..."
# GitHub lists releases by version, newest first: a test build of the next
# version comes before the release it follows.
curl -fsSL -o .baristore/releases.json "https://api.github.com/repos/barismd/BariStore/releases?per_page=30" || exit 1
release=$(grep -o -m 1 'download/v[0-9A-Za-z.-]*/baristore.wasm' .baristore/releases.json)
rm -f .baristore/releases.json
if [ -z "$release" ]; then
  echo "No BariStore build was found on GitHub. Try again later."
  exit 1
fi
curl -fsSL -o bin/baristore.new "https://github.com/barismd/BariStore/releases/$release" || exit 1
mv -f bin/baristore.new bin/baristore.wasm || exit 1
bin/baristore.wasm install || exit 1
. ./.rootshellrc
baristore
