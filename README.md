# School Arcade Game Template

Use this template repository to package your game so the school arcade cabinet (running **Bazzite + Pegasus Frontend**) can automatically download, validate, and keep your game up to date.

---

## 1. Required Folder Structure

Keep this exact layout at the root of your repository:

```text
your-game-repo/
├── arcade.json              # Required game manifest
├── media/                   # Required artwork (4 valid PNG files)
│   ├── boxfront.png         # Recommended: 600x900
│   ├── logo.png             # Recommended: 800x400 (transparent PNG looks best)
│   ├── screenshot.png       # Recommended: 1920x1080
│   └── background.png       # Recommended: 1920x1080
└── <your game files>        # Exported Linux build or engine entrypoint
```

### Important Rules
- **Do NOT add** `metadata.pegasus.txt`, `metadata.txt`, or `launch.sh`—the arcade cabinet generates Pegasus metadata automatically.
- **No symlinks** anywhere in the repository.
- **Size quota:** Keep your repository under **500 MB** (and under 5,000 files).
- **Offline sandbox:** Games run without internet access, with `/game` mounted **read-only**, and a private writable save folder mounted as `$HOME`.

---

## 2. Supported Engines

| Engine | `"engine"` value | `"entrypoint"` example | What to Commit |
| :--- | :--- | :--- | :--- |
| **Godot** | `"godot"` | `"MyGame.x86_64"` *(or `"MyGame.pck"`)* | Self-contained **Linux (x86_64)** export (`.x86_64` + `.pck`, or embedded PCK) |
| **Unity** | `"unity"` | `"MyGame.x86_64"` | Linux build (`MyGame.x86_64`, `MyGame_Data/`, `UnityPlayer.so`) |
| **LÖVE2D** | `"love2d"` | `"mygame.love"` *(or `"src"`)* | `.love` archive, or a folder containing `main.lua` |
| **Pygame** | `"pygame"` | `"main.py"` | `main.py` + your Python modules and assets |
| **PICO-8** | `"pico8"` | `"mygame.p8.png"` *(or `"mygame.p8"`)* | Single `.p8` or `.p8.png` cartridge |
| **raylib** | `"raylib"` | `"mygame"` | Compiled Linux ELF executable (`+x`), statically linked or with `libraylib.so` |

---

## 3. Editing `arcade.json`

Update [`arcade.json`](arcade.json) with your game's metadata:

```json
{
  "title": "Dungeon Rhythm",
  "engine": "godot",
  "entrypoint": "DungeonRhythm.x86_64",
  "authors": [
    {
      "name": "Alex Rivera",
      "class_year": 2027,
      "role": "Programming"
    },
    {
      "name": "Samira Patel",
      "class_year": 2028,
      "role": "Art & Music"
    }
  ],
  "genres": ["Roguelike", "Rhythm", "Action"],
  "tags": ["co-op", "pixel-art", "boss-rush", "synthwave"],
  "players": "1-2",
  "release": "2026-12-16",
  "description": "Battle dungeon bosses to the beat!\nPress Escape or Start+Select to quit."
}
```

- **`authors`** *(required)*: List of all student creators with their `name`, 4-digit graduating `class_year` (e.g., `2027`), and optional `role`.
- **`genres`** *(required)*: List of 1–5 genres (supports cross-genre games!).
- **`tags`** *(optional)*: Up to 15 creative tags to help players discover your game. Graduating class tags (e.g., `Class of 2027`) are added automatically by the arcade cabinet.

---

## 4. Godot Export Checklist

If you are building in **Godot**:

1. Export for **Linux (`x86_64`)** (not Windows `.exe`).
2. **Windows/macOS users:** Mark the Linux binary executable in Git before pushing:
   ```bash
   git update-index --chmod=+x MyGame.x86_64
   ```
3. **Save data:** Always save high scores and settings to `user://` (never next to the executable—your game folder is read-only on the cabinet!).
4. **Fullscreen & Clean Exit:** Start in Fullscreen and make sure players can exit cleanly (`get_tree().quit()`) using `Escape` or a Start+Select arcade button combo.
5. **Godot C# / .NET:** Make sure to include the exported `data_<Project>_linuxbsd_x86_64/` directory alongside your `.x86_64` binary.

---

## 5. Testing Before You Push

Run the included validator locally from the root of your repo (requires only Python 3, no extra packages):

```bash
python3 validate_repo.py --strict .
```

Every check should show **`PASS`**.

### Automated CI Checks
- **GitHub / Gitea / Forgejo:** The included [`.github/workflows/validate.yml`](.github/workflows/validate.yml) runs `validate_repo.py --strict` automatically on every push and pull request.
- **GitLab (if self-hosted on GitLab):** Add a `.gitlab-ci.yml`:
  ```yaml
  validate_arcade:
    image: python:3.12-slim
    script:
      - python3 validate_repo.py --strict --no-color .
  ```

> **Note:** Even if a push fails validation, the arcade cabinet keeps your previous working version live until you push a fix!
