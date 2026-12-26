#!/usr/bin/env python3
"""Same-job ui-test-actions v5.9.0 LiveUI qualification observer for P2pKit samples.

Drives real end-to-end UI flows across:
  - desktop-linux   (Compose Desktop on ubuntu-24.04 via AT-SPI2 / Xvfb)
  - desktop-windows (Compose Desktop on windows-2025 via Windows UIA)
  - android         (Compose Android on ubuntu-24.04 KVM API 35 emulator)
  - ios-x86sim      (SwiftUI iOS sample on ubuntu-24.04 via DarwinKit x86sim)

Coordinates with scripts/uita_peer_controller.py over a local JSON command dir
to verify real authenticated secure-v2 manual connect/pairing, bidirectional
messaging, durable file transfer (Reject, Accept->Commit SHA-256, Accept->Cancel),
disconnect/reconnect UI recovery, and clean Stop teardown.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple


class PeerClient:
    def __init__(self, ctrl_dir: Path) -> None:
        self.ctrl_dir = ctrl_dir
        self._seq = 0

    def wait_ready(self, timeout: float = 30.0) -> Dict[str, Any]:
        p = self.ctrl_dir / "peer-ready.json"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if p.is_file():
                return json.loads(p.read_text(encoding="utf-8"))
            time.sleep(0.1)
        raise TimeoutError(f"Peer controller did not write {p} within {timeout}s")

    def call(self, op: str, timeout: float = 35.0, **kwargs: Any) -> Dict[str, Any]:
        self._seq += 1
        cid = f"{self._seq:04d}"
        req = {"id": cid, "op": op, **kwargs}
        tmp = self.ctrl_dir / f"cmd-{cid}.tmp"
        dst = self.ctrl_dir / f"cmd-{cid}.json"
        tmp.write_text(json.dumps(req), encoding="utf-8")
        tmp.replace(dst)
        res_path = self.ctrl_dir / f"res-{cid}.json"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if res_path.is_file():
                data = json.loads(res_path.read_text(encoding="utf-8"))
                res_path.unlink(missing_ok=True)
                return data
            time.sleep(0.05)
        raise TimeoutError(f"Peer op {op} (id={cid}) timed out after {timeout}s")


def wait_for_connection(runner_temp: Path, timeout: float = 300.0) -> Path:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        matches = sorted(runner_temp.glob("ui-session-*/connection.json"))
        if matches:
            return matches[-1]
        time.sleep(0.3)
    raise TimeoutError(f"No ui-session-*/connection.json found under {runner_temp} within {timeout}s")


def iter_nodes(obj: Any) -> Iterable[Dict[str, Any]]:
    if isinstance(obj, dict):
        yield obj
        for key in ("children", "nodes", "elements", "items", "windows"):
            child = obj.get(key)
            if isinstance(child, list):
                for item in child:
                    yield from iter_nodes(item)
        for key in ("root", "tree", "result", "snapshot"):
            sub = obj.get(key)
            if isinstance(sub, (dict, list)):
                yield from iter_nodes(sub)
    elif isinstance(obj, list):
        for item in obj:
            yield from iter_nodes(item)


def node_texts(node: Dict[str, Any]) -> List[str]:
    vals: List[str] = []
    for k in ("name", "label", "text", "title", "value", "identifier", "id", "description", "content_description", "hint"):
        v = node.get(k)
        if isinstance(v, str) and v.strip():
            vals.append(v.strip())
    return vals


def node_center(node: Dict[str, Any]) -> Optional[Tuple[int, int]]:
    for key in ("bounds", "frame", "rect"):
        b = node.get(key)
        if isinstance(b, dict):
            if all(k in b for k in ("x", "y", "width", "height")):
                w, h = float(b["width"]), float(b["height"])
                if w > 0 and h > 0:
                    return int(float(b["x"]) + w / 2), int(float(b["y"]) + h / 2)
            if all(k in b for k in ("left", "top", "right", "bottom")):
                w = float(b["right"]) - float(b["left"])
                h = float(b["bottom"]) - float(b["top"])
                if w > 0 and h > 0:
                    return int(float(b["left"]) + w / 2), int(float(b["top"]) + h / 2)
    return None


class UiDriver:
    def __init__(self, ui: Any, out_dir: Path, target: str, adb_serial: str = "emulator-5554") -> None:
        self.ui = ui
        self.out_dir = out_dir
        self.target = target
        self.adb_serial = adb_serial
        self.shots = out_dir / "screenshots"
        self.shots.mkdir(parents=True, exist_ok=True)
        self.shot_index = 0
        self.steps: List[Dict[str, Any]] = []

    def record(self, name: str, ok: bool, detail: Any = None) -> None:
        entry = {"step": name, "ok": ok, "ts": round(time.time(), 3), "detail": detail}
        self.steps.append(entry)
        print(f"[UITA:{self.target}] {'PASS' if ok else 'FAIL'} {name}: {detail}", flush=True)

    def _is_png_body_black(self, png: bytes) -> bool:
        """Return True when the app surface below the iOS status bar is still unrendered (#000000)."""
        try:
            import io
            from PIL import Image  # type: ignore

            im = Image.open(io.BytesIO(png)).convert("L")
            w, h = im.size
            body = im.crop((0, int(h * 0.12), w, int(h * 0.90)))
            _, max_lum = body.getextrema()
            if max_lum <= 20:
                return True
            hist = body.histogram()
            total = max(1, body.width * body.height)
            lit = sum(hist[24:])
            return (lit / total) < 0.05
        except Exception:
            return False

    def wait_for_non_black_frame(self, timeout: float = 30.0) -> None:
        """Wait for software Metal/Vulkan (llvmpipe) to flush the first visible app frame."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                raw = self.ui.screenshot()
                png = raw["png"] if isinstance(raw, dict) else raw
                if png and not self._is_png_body_black(png):
                    return
            except Exception:
                pass
            time.sleep(0.5)

    def snap(self, label: str) -> str:
        self.shot_index += 1
        fname = f"{self.shot_index:02d}-{label}.png"
        try:
            raw = self.ui.screenshot()
            png = raw["png"] if isinstance(raw, dict) else raw
            (self.shots / fname).write_bytes(png)
            return fname
        except Exception as exc:
            self.record(f"screenshot:{label}", False, str(exc))
            return ""

    def tree_nodes(self) -> List[Dict[str, Any]]:
        snap = self.ui.inspect(limit=500)
        return list(iter_nodes(snap))

    def all_visible_text(self) -> List[str]:
        seen: List[str] = []
        for n in self.tree_nodes():
            for t in node_texts(n):
                if t not in seen:
                    seen.append(t)
        return seen

    def _tesseract_bin(self) -> Optional[str]:
        found = shutil.which("tesseract")
        if found:
            return found
        for cand in (r"C:\Program Files\Tesseract-OCR\tesseract.exe", "/usr/bin/tesseract"):
            if Path(cand).is_file():
                return cand
        return None

    def _tesseract_env(self, tess: str) -> Dict[str, str]:
        env = dict(os.environ)
        if not env.get("TESSDATA_PREFIX"):
            tessdata = Path(tess).parent / "tessdata"
            if tessdata.is_dir():
                env["TESSDATA_PREFIX"] = str(tessdata)
        return env

    def _log_tesseract_failure(self, kind: str, rc: int, stderr: str) -> None:
        count = getattr(self, "_tess_err_count", 0)
        if count < 3:
            self._tess_err_count = count + 1
            print(
                f"[UITA:{self.target}] tesseract {kind} failed rc={rc} stderr={stderr.strip()[:240]!r}",
                flush=True,
            )

    def _run_tesseract_tsv(
        self, tess: str, img_path: Path, *, scale: int = 1, is_button_pass: bool = False
    ) -> List[Dict[str, Any]]:
        proc = subprocess.run(
            [tess, str(img_path), "stdout", "--psm", "11", "tsv"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=self._tesseract_env(tess),
            timeout=25,
            check=False,
        )
        if proc.returncode != 0:
            self._log_tesseract_failure("tsv", proc.returncode, proc.stderr or "")
            return []
        words: List[Dict[str, Any]] = []
        lines: Dict[Tuple[str, str, str], List[Tuple[str, int, int, int, int]]] = {}
        for row in proc.stdout.splitlines()[1:]:
            cols = row.split("\t")
            if len(cols) < 12:
                continue
            txt = cols[11].strip()
            if not txt:
                continue
            try:
                left = int(cols[6]) // scale
                top = int(cols[7]) // scale
                width = int(cols[8]) // scale
                height = int(cols[9]) // scale
            except ValueError:
                continue
            if width <= 0 or height <= 0:
                continue
            key = (cols[2], cols[3], cols[4])
            lines.setdefault(key, []).append((txt, left, top, left + width, top + height))
            words.append(
                {
                    "text": txt,
                    "cx": left + width // 2,
                    "cy": top + height // 2,
                    "x1": left,
                    "y1": top,
                    "x2": left + width,
                    "y2": top + height,
                    "button": is_button_pass,
                    "standalone": False,
                    "_line_key": key,
                }
            )
        out: List[Dict[str, Any]] = []
        word_line_len: Dict[Tuple[str, str, str], int] = {k: len(v) for k, v in lines.items()}
        for w in words:
            w["line_words"] = word_line_len.get(w.pop("_line_key"), 1)
        for items in lines.values():
            joined = " ".join(x[0] for x in items)
            x1 = min(x[1] for x in items)
            y1 = min(x[2] for x in items)
            x2 = max(x[3] for x in items)
            y2 = max(x[4] for x in items)
            out.append(
                {
                    "text": joined,
                    "cx": (x1 + x2) // 2,
                    "cy": (y1 + y2) // 2,
                    "x1": x1,
                    "y1": y1,
                    "x2": x2,
                    "y2": y2,
                    "button": is_button_pass,
                    "standalone": True,
                    "line_words": len(items),
                }
            )
        out.extend(words)
        return out

    def _run_tesseract_line(self, tess: str, img_path: Path) -> str:
        proc = subprocess.run(
            [tess, str(img_path), "stdout", "--psm", "7"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=self._tesseract_env(tess),
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            self._log_tesseract_failure("line", proc.returncode, proc.stderr or "")
            return ""
        return " ".join(proc.stdout.split()).strip()

    def _find_colored_button_rects(self, im: Any) -> List[Tuple[int, int, int, int]]:
        """Locate Material3 purple filled buttons via 4x connected components (B-G>=35 and R>=G, excluding blue wallpaper)."""
        from PIL import Image  # type: ignore

        w, h = im.size
        sw, sh = max(1, w // 4), max(1, h // 4)
        small = im.resize((sw, sh), Image.BILINEAR)
        px = small.load()

        def is_filled_button(x: int, y: int) -> bool:
            r, g, b = px[x, y]
            # Material3 primary purple (#6750A4: B-G=84, R>=G; excludes blue wallpaper where R<G)
            # or Material3 error red (#B3261E: R-G>=80 and R-B>=80; excludes light pink banner).
            return ((b - g) >= 35 and r >= g) or ((r - g) >= 80 and (r - b) >= 80 and r >= 140)

        visited = bytearray(sw * sh)
        rects: List[Tuple[int, int, int, int]] = []
        for y in range(sh):
            row_off = y * sw
            for x in range(sw):
                idx = row_off + x
                if visited[idx] or not is_filled_button(x, y):
                    continue
                visited[idx] = 1
                stack = [(x, y)]
                min_x = max_x = x
                min_y = max_y = y
                area = 0
                while stack:
                    cx, cy = stack.pop()
                    area += 1
                    if cx < min_x:
                        min_x = cx
                    if cx > max_x:
                        max_x = cx
                    if cy < min_y:
                        min_y = cy
                    if cy > max_y:
                        max_y = cy
                    for nx, ny in ((cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1)):
                        if 0 <= nx < sw and 0 <= ny < sh:
                            nidx = ny * sw + nx
                            if not visited[nidx] and is_filled_button(nx, ny):
                                visited[nidx] = 1
                                stack.append((nx, ny))
                x1, y1 = max(0, min_x * 4 - 2), max(0, min_y * 4 - 2)
                x2, y2 = min(w, (max_x + 1) * 4 + 2), min(h, (max_y + 1) * 4 + 2)
                bw, bh = x2 - x1, y2 - y1
                if area >= 20 and 36 <= bw <= w and 20 <= bh <= 85:
                    rects.append((x1, y1, x2, y2))
        return rects

    def _prepare_pill_button_crop(self, im: Any, rect: Tuple[int, int, int, int]) -> Optional[Any]:
        """Mask pill corners, lift dark fill to white, tightly crop to text ink, pad, and upscale 3x."""
        from PIL import Image, ImageOps  # type: ignore

        x1, y1, x2, y2 = rect
        btn = im.crop((x1, y1, x2, y2)).convert("RGB")
        bw, bh = btn.size
        if bw < 12 or bh < 12:
            return None
        px = btn.load()
        rad = bh / 2.0
        inner_r2 = max(1.0, (rad - 5.0) ** 2)
        clean = Image.new("L", (bw, bh), 255)
        cpx = clean.load()
        # Sample background luminance inside the safe pill center strip.
        bg_samples = [
            int(0.299 * r + 0.587 * g + 0.114 * b)
            for (r, g, b) in (
                px[bw // 2, min(bh - 1, 4)],
                px[bw // 2, max(0, bh - 5)],
                px[max(0, min(bw - 1, int(rad) + 5)), bh // 2],
                px[max(0, min(bw - 1, bw - int(rad) - 6)), bh // 2],
            )
        ]
        bg_lum = sorted(bg_samples)[1]
        floor_lum = min(210, bg_lum + 26)
        span = max(20.0, 255.0 - floor_lum)
        for py in range(4, max(4, bh - 4)):
            dy = py - rad
            dy2 = dy * dy
            for px_x in range(4, max(4, bw - 4)):
                if px_x < rad:
                    dx = rad - px_x
                    if dx * dx + dy2 > inner_r2:
                        continue
                elif px_x > bw - rad:
                    dx = px_x - (bw - rad)
                    if dx * dx + dy2 > inner_r2:
                        continue
                r, g, b = px[px_x, py]
                lum = 0.299 * r + 0.587 * g + 0.114 * b
                if lum > floor_lum:
                    val = int(255.0 - (lum - floor_lum) * (255.0 / span))
                    cpx[px_x, py] = 0 if val < 0 else (255 if val > 255 else val)
        ink_bbox = ImageOps.invert(clean).getbbox()
        if ink_bbox is None:
            return None
        clean = clean.crop(ink_bbox)
        clean = ImageOps.expand(clean, border=16, fill=255)
        return clean.resize((clean.width * 3, clean.height * 3), Image.BICUBIC)

    def ocr_boxes(self) -> List[Dict[str, Any]]:
        """Extract OCR text boxes from 2x normal grayscale plus cropped 3x single-line button OCR."""
        tess = self._tesseract_bin()
        if not tess:
            if not getattr(self, "_tess_missing_logged", False):
                self._tess_missing_logged = True
                print(f"[UITA:{self.target}] tesseract binary not found on PATH or standard paths", flush=True)
            return []
        raw = self.ui.screenshot()
        png = raw["png"] if isinstance(raw, dict) else raw
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
            tf.write(png)
            img_path = Path(tf.name)
        up_path: Optional[Path] = None
        crop_paths: List[Path] = []
        try:
            out: List[Dict[str, Any]] = []
            try:
                from PIL import Image  # type: ignore

                with Image.open(img_path) as raw_im:
                    im = raw_im.convert("RGB")
                gray = im.convert("L")
                scale = 2
                w, h = gray.size
                with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf_up:
                    up_path = Path(tf_up.name)
                gray.resize((w * scale, h * scale), Image.BICUBIC).save(up_path)
                out.extend(self._run_tesseract_tsv(tess, up_path, scale=scale, is_button_pass=False))

                # Detect each colored Material3 button rectangle, mask rounded corners, tightly crop
                # to text ink, upscale 3x BICUBIC, and OCR as a single line (--psm 7).
                for rect in self._find_colored_button_rects(im):
                    x1, y1, x2, y2 = rect
                    crop = self._prepare_pill_button_crop(im, rect)
                    if crop is None:
                        continue
                    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf_c:
                        cpath = Path(tf_c.name)
                    crop_paths.append(cpath)
                    crop.save(cpath)
                    txt = re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9()]+$", "", self._run_tesseract_line(tess, cpath)).strip()
                    if txt:
                        out.append(
                            {
                                "text": txt,
                                "cx": (x1 + x2) // 2,
                                "cy": (y1 + y2) // 2,
                                "x1": x1,
                                "y1": y1,
                                "x2": x2,
                                "y2": y2,
                                "button": True,
                                "standalone": True,
                            }
                        )
            except Exception as exc:
                print(f"[UITA:{self.target}] OCR PIL fallback: {exc}", flush=True)
                out.extend(self._run_tesseract_tsv(tess, img_path, scale=1, is_button_pass=False))
            return out
        finally:
            img_path.unlink(missing_ok=True)
            if up_path is not None:
                up_path.unlink(missing_ok=True)
            for cp in crop_paths:
                cp.unlink(missing_ok=True)

    def find_node(
        self,
        *,
        exact: Optional[str] = None,
        contains: Optional[str] = None,
        roles: Optional[Tuple[str, ...]] = None,
    ) -> Optional[Dict[str, Any]]:
        for n in self.tree_nodes():
            role = str(n.get("role") or n.get("type") or n.get("control_type") or "").lower()
            if roles and not any(r in role for r in roles):
                continue
            texts = node_texts(n)
            if exact is not None and any(t == exact for t in texts):
                return n
            if contains is not None and any(contains in t for t in texts):
                return n
        return None

    def wait_for_text(self, needle: str, timeout: float = 20.0, *, auto_scroll: bool = False) -> str:
        deadline = time.monotonic() + timeout
        last_texts: List[str] = []
        scrolls = 0
        while time.monotonic() < deadline:
            last_texts = self.all_visible_text()
            for t in last_texts:
                if needle in t:
                    return t
            if self.target in ("desktop-linux", "desktop-windows"):
                ocr = self.ocr_boxes()
                for box in ocr:
                    if needle.lower() in box["text"].lower():
                        return box["text"]
                if ocr:
                    last_texts = [b["text"] for b in ocr[:30]]
            if auto_scroll and scrolls < 8:
                self.scroll_down()
                scrolls += 1
            else:
                time.sleep(0.4)
        raise TimeoutError(f"Text containing {needle!r} not observed within {timeout}s; sample={last_texts[:30]}")

    def ensure_android_node_in_viewport(
        self,
        *,
        exact: Optional[str] = None,
        contains: Optional[str] = None,
        roles: Optional[Tuple[str, ...]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Scroll Android viewport so target node sits clear of status and gesture nav bars."""
        if self.target != "android":
            return self.find_node(exact=exact, contains=contains, roles=roles)
        _, h = self._android_screen_size()
        top_margin = 72
        bottom_margin = 72
        for _ in range(4):
            node = self.find_node(exact=exact, contains=contains, roles=roles)
            if node is None:
                return None
            center = node_center(node)
            if center is None:
                return node
            if center[1] > h - bottom_margin:
                self.scroll_down()
            elif center[1] < top_margin:
                self.scroll_up()
            else:
                return node
        return self.find_node(exact=exact, contains=contains, roles=roles)

    def click_label(
        self,
        label: str,
        *,
        contains: bool = False,
        roles: Optional[Tuple[str, ...]] = None,
        timeout: float = 15.0,
    ) -> None:
        if self.target == "android":
            self.ensure_android_node_in_viewport(
                exact=None if contains else label,
                contains=label if contains else None,
                roles=roles,
            )
        # First try native selector click when exact.
        if not contains:
            for sel in ({"name": label}, {"text": label}, {"label": label}):
                try:
                    self.ui.click(sel)
                    time.sleep(0.35)
                    return
                except Exception:
                    pass
        deadline = time.monotonic() + timeout
        last_ocr: List[Dict[str, Any]] = []
        while time.monotonic() < deadline:
            if self.target == "android":
                node = self.ensure_android_node_in_viewport(
                    exact=None if contains else label,
                    contains=label if contains else None,
                    roles=roles,
                )
            else:
                node = self.find_node(exact=None if contains else label, contains=label if contains else None, roles=roles)
            if node is not None:
                ref = node.get("ref")
                nid = node.get("id")
                if ref:
                    try:
                        self.ui.click(ref=ref)
                        time.sleep(0.35)
                        return
                    except Exception:
                        pass
                center = node_center(node)
                if center is not None:
                    cmd = "touch.tap" if self.target == "android" else "pointer.click"
                    try:
                        self.ui.action(cmd, {"x": center[0], "y": center[1]})
                    except Exception:
                        self.ui.action("pointer.click", {"x": center[0], "y": center[1]})
                    time.sleep(0.35)
                    return
                if nid:
                    try:
                        self.ui.click(id=nid)
                        time.sleep(0.35)
                        return
                    except Exception:
                        pass
            if self.target in ("desktop-linux", "desktop-windows"):
                ocr = self.ocr_boxes()
                last_ocr = ocr
                matches = []
                for box in ocr:
                    if not contains and not box["button"] and not box["standalone"] and box.get("line_words", 1) > 3:
                        continue
                    txt = re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9()]+$", "", box["text"]).strip().lower()
                    lbl = label.lower()
                    matched = (lbl in txt) if contains else (txt == lbl)
                    if matched:
                        # Prefer white-on-colored buttons, then standalone lines, then lower y (avoiding header prose).
                        matches.append((1 if box["button"] else 0, 1 if box["standalone"] else 0, box["cy"], box))
                if matches:
                    matches.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
                    best = matches[0][3]
                    self.ui.action("pointer.click", {"x": best["cx"], "y": best["cy"]})
                    time.sleep(0.35)
                    return
            time.sleep(0.35)
        diag = ""
        if self.target in ("desktop-linux", "desktop-windows"):
            btns = [(b["text"], b["cx"], b["cy"]) for b in last_ocr if b.get("button")]
            sample = [b["text"] for b in last_ocr if not b.get("button")][:20]
            diag = f"; buttons={btns} ocr_sample={sample}"
        raise TimeoutError(f"Could not find/click control {label!r} (contains={contains}) within {timeout}s{diag}")

    def dismiss_android_ime(self) -> None:
        # Never send KEYCODE_BACK on Android: if the soft keyboard is hidden, BACK exits
        # MainActivity to the launcher. Hard-keyboard IME suppression is configured at AVD boot.
        return

    def dismiss_ios_keyboard(self) -> None:
        if self.target != "ios-x86sim":
            return
        done = self.find_node(exact="Done", roles=("button",))
        if done is not None:
            center = node_center(done)
            if center is not None:
                try:
                    self.ui.action("pointer.click", {"x": center[0], "y": center[1]})
                    time.sleep(0.35)
                except Exception:
                    pass

    def ensure_ios_field_above_keyboard(self, field_label: str, *, contains: bool = True) -> None:
        """Scroll SwiftUI form so textfield sits above y=440 (above the y=518 iOS soft keyboard)."""
        if self.target != "ios-x86sim":
            return
        for _ in range(5):
            node = self.find_node(exact=None if contains else field_label, contains=field_label if contains else None)
            if node is None:
                return
            center = node_center(node)
            if center is None or center[1] <= 440:
                return
            delta = min(220, max(100, center[1] - 300))
            self.ui.action(
                "pointer.swipe",
                {"x": 200, "y": 500, "end_x": 200, "end_y": 500 - delta, "duration_ms": 950},
            )
            time.sleep(0.5)

    def type_into(self, field_label: str, text: str, *, contains: bool = True, timeout: float = 15.0) -> None:
        if self.target == "ios-x86sim":
            self.dismiss_ios_keyboard()
            self.ensure_ios_field_above_keyboard(field_label, contains=contains)
        self.click_label(field_label, contains=contains, timeout=timeout)
        time.sleep(0.25)
        if self.target == "ios-x86sim":
            self.ui.action("text.insert", {"text": text})
            time.sleep(0.35)
            self.dismiss_ios_keyboard()
        else:
            self.ui.action("text.insert", {"text": text, "replace": True})
            time.sleep(0.35)
            self.dismiss_android_ime()

    def _android_screen_size(self) -> Tuple[int, int]:
        if not hasattr(self, "_cached_android_size"):
            w, h = 320, 640
            res = subprocess.run(
                ["adb", "-s", self.adb_serial, "shell", "wm", "size"],
                capture_output=True,
                text=True,
                check=False,
            )
            m = re.search(r"(\d+)x(\d+)", res.stdout or "")
            if m:
                w, h = int(m.group(1)), int(m.group(2))
            self._cached_android_size = (w, h)
        return self._cached_android_size

    def scroll_down(self) -> None:
        try:
            if self.target == "android":
                w, h = self._android_screen_size()
                subprocess.run(
                    [
                        "adb",
                        "-s",
                        self.adb_serial,
                        "shell",
                        "input",
                        "swipe",
                        str(w // 2),
                        str(int(h * 0.72)),
                        str(w // 2),
                        str(int(h * 0.35)),
                        "250",
                    ],
                    check=False,
                )
            elif self.target == "ios-x86sim":
                self.ui.action("pointer.swipe", {"x": 200, "y": 550, "end_x": 200, "end_y": 350, "duration_ms": 750})
                time.sleep(0.8)
                return
            else:
                # 695 - 260 = 435px > 380px Timeline height, so at least one point is always
                # outside the inner Timeline LazyColumn and scrolls the outer right Column.
                self.ui.action("pointer.scroll", {"x": 680, "y": 260, "dy": 5})
                self.ui.action("pointer.scroll", {"x": 680, "y": 695, "dy": 5})
        except Exception:
            pass
        time.sleep(0.5)

    def scroll_desktop(self, x: int, y: int, dy: int) -> None:
        try:
            self.ui.action("pointer.scroll", {"x": x, "y": y, "dy": dy})
        except Exception:
            pass
        time.sleep(0.45)

    def scroll_up(self) -> None:
        try:
            if self.target == "android":
                w, h = self._android_screen_size()
                subprocess.run(
                    [
                        "adb",
                        "-s",
                        self.adb_serial,
                        "shell",
                        "input",
                        "swipe",
                        str(w // 2),
                        str(int(h * 0.25)),
                        str(w // 2),
                        str(int(h * 0.85)),
                        "250",
                    ],
                    check=False,
                )
            elif self.target == "ios-x86sim":
                self.ui.action("pointer.swipe", {"x": 200, "y": 250, "end_x": 200, "end_y": 600, "duration_ms": 750})
                time.sleep(0.8)
                return
            else:
                self.ui.action("pointer.scroll", {"x": 680, "y": 260, "dy": -6})
                self.ui.action("pointer.scroll", {"x": 680, "y": 695, "dy": -6})
        except Exception:
            pass
        time.sleep(0.5)

    def _invoke_ios_button_tap(self, label: str, node: Dict[str, Any], strategy: str) -> None:
        ref = node.get("ref")
        nid = node.get("id")
        center = node_center(node)

        def try_native() -> bool:
            if ref:
                try:
                    self.ui.click(ref=ref)
                    return True
                except Exception:
                    pass
            for sel in ({"label": label}, {"name": label}):
                try:
                    self.ui.click(sel)
                    return True
                except Exception:
                    pass
            if nid:
                try:
                    self.ui.click(id=nid)
                    return True
                except Exception:
                    pass
            return False

        def try_touch() -> bool:
            if center is None:
                return False
            try:
                self.ui.action("touch.tap", {"x": center[0], "y": center[1]})
                return True
            except Exception:
                return False

        def try_pointer() -> bool:
            if center is None:
                return False
            try:
                self.ui.action("pointer.click", {"x": center[0], "y": center[1]})
                return True
            except Exception:
                return False

        order_map = {
            "native": (try_native, try_touch, try_pointer),
            "touch": (try_touch, try_pointer, try_native),
            "pointer": (try_pointer, try_touch, try_native),
        }
        for fn in order_map.get(strategy, order_map["native"]):
            if fn():
                return
        self.click_label(label, roles=("button",))

    def tap_ios_button_reliably(
        self,
        label: str,
        *,
        wait_disappear: bool = False,
        strategy: str = "auto",
    ) -> None:
        """Ensure a SwiftUI button is clear of the top safe-area header and tap it reliably."""
        self.dismiss_ios_keyboard()
        for step in range(6):
            node = self.find_node(exact=label, roles=("button",))
            if node is None:
                if step < 3:
                    self.scroll_up()
                else:
                    self.scroll_down()
                continue
            center = node_center(node)
            if center is None:
                break
            if center[1] < 130:
                self.scroll_up()
            elif center[1] > 740:
                self.scroll_down()
            else:
                break
        time.sleep(0.4)
        strategies = ("native", "touch", "pointer") if strategy == "auto" else (strategy,)
        attempts = len(strategies) if wait_disappear else 1
        for attempt in range(attempts):
            node = self.find_node(exact=label, roles=("button",))
            if node is None:
                if wait_disappear and attempt > 0:
                    return
                raise RuntimeError(f"iOS button {label!r} not found in accessibility tree")
            self._invoke_ios_button_tap(label, node, strategies[attempt % len(strategies)])
            if not wait_disappear:
                time.sleep(0.8)
                return
            # Poll up to 2.5s before trying the next tap strategy so slow emulated async actions
            # are not double-tapped, and fail loudly if the button stays stuck after all attempts.
            disappear_deadline = time.monotonic() + 2.5
            while time.monotonic() < disappear_deadline:
                time.sleep(0.3)
                if self.find_node(exact=label, roles=("button",)) is None:
                    return
        raise RuntimeError(
            f"iOS button {label!r} remained present after {attempts} tap attempt(s)"
        )

    def wait_for_ios_button(self, label: str, timeout: float = 15.0) -> Dict[str, Any]:
        """Wait for a SwiftUI button node on iOS, scrolling down toward active transfer rows if needed."""
        deadline = time.monotonic() + timeout
        scrolls = 0
        while time.monotonic() < deadline:
            node = self.find_node(exact=label, roles=("button",))
            if node is not None:
                return node
            if scrolls < 6:
                self.scroll_down()
                scrolls += 1
            time.sleep(0.4)
        raise TimeoutError(f"Timed out waiting for iOS button {label!r}")

    def ensure_ios_text_visible(self, text: str, timeout: float = 20.0) -> None:
        """Wait for text on iOS and scroll its AX node into the visible safe-area viewport."""
        self.wait_for_text(text, timeout=timeout, auto_scroll=True)
        for _ in range(8):
            node = self.find_node(contains=text)
            if node is None:
                self.scroll_down()
                continue
            center = node_center(node)
            if center is None:
                break
            if center[1] < 130:
                self.scroll_up()
            elif center[1] > 740:
                self.scroll_down()
            else:
                break
        time.sleep(0.3)

    def wait_for_desktop_stopped(self, timeout: float = 25.0) -> None:
        """Wait until Desktop SetupScreen finishes Stopping... and re-enables the Start button."""
        deadline = time.monotonic() + timeout
        last_sample: List[str] = []
        while time.monotonic() < deadline:
            boxes = self.ocr_boxes()
            last_sample = [b["text"] for b in boxes][:30]
            all_lower = " ".join(b["text"].lower() for b in boxes)
            still_stopping = ("stopping" in all_lower) or ("stop the room" in all_lower)
            has_start_button = any(
                (b["button"] or b["standalone"])
                and re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", b["text"]).strip().lower() == "start"
                for b in boxes
            )
            if has_start_button and not still_stopping:
                return
            time.sleep(0.5)
        raise TimeoutError(f"Desktop did not finish stopping cleanly within {timeout}s; ocr_sample={last_sample}")


def run_desktop_flow(drv: UiDriver, peer_cli: PeerClient, peer_info: Dict[str, Any]) -> None:
    if drv.target == "desktop-windows":
        try:
            wins: List[Dict[str, Any]] = []
            win = None
            for _ in range(8):
                resp = drv.ui.action("windows.list", {})
                payload = resp.get("result") if isinstance(resp, dict) and isinstance(resp.get("result"), dict) else resp
                wins = payload.get("windows", []) if isinstance(payload, dict) else []
                win = next(
                    (w for w in wins if "p2pkit" in str(w.get("title") or w.get("name") or "").lower()),
                    None,
                )
                if win and win.get("id"):
                    break
                time.sleep(0.5)
            if win and win.get("id"):
                drv.ui.action("windows.focus", {"id": win["id"]})
                drv.ui.action("windows.move_resize", {"id": win["id"], "x": 0, "y": 0, "width": 1024, "height": 716})
                time.sleep(0.5)
                print(f"[UITA:desktop-windows] resized window id={win['id']} to 1024x716 at (0,0)", flush=True)
            else:
                print(f"[UITA:desktop-windows] windows.list had no P2pKit match: {wins[:5]}", flush=True)
        except Exception as exc:
            print(f"[UITA:desktop-windows] window resize note: {exc}", flush=True)
        # Fallback: if window is still offset below y=10, double-click its title bar to maximize above taskbar.
        wnode = drv.find_node(contains="P2pKit", roles=("window",))
        if wnode is not None:
            b = wnode.get("bounds") or {}
            if float(b.get("y", 0)) > 10:
                tx = int(float(b.get("x", 48)) + 260)
                ty = int(float(b.get("y", 48)) + 16)
                try:
                    drv.ui.action("pointer.double_tap", {"x": tx, "y": ty})
                    time.sleep(0.5)
                    print(f"[UITA:desktop-windows] maximized via titlebar double-tap ({tx},{ty})", flush=True)
                except Exception as exc:
                    print(f"[UITA:desktop-windows] titlebar maximize note: {exc}", flush=True)
    drv.wait_for_text("Test Harness", timeout=25.0)
    drv.snap("01-setup")
    drv.record("launch-tree", True, {"visibleSample": drv.all_visible_text()[:25]})

    # 1. Start the room kit
    drv.click_label("Start")
    drv.wait_for_text("Discovered peers", timeout=20.0)
    drv.snap("02-running")
    drv.record("start-kit", True, "Room screen active")

    # 2. Manual host:port + fingerprint pairing
    manual_token = f"{peer_info['host']}:{peer_info['port']} {peer_info['fingerprint']}"
    for _ in range(4):
        if any("connect host" in b["text"].lower() for b in drv.ocr_boxes()):
            break
        drv.scroll_desktop(220, 520, 5)
    drv.type_into("Connect host:port", manual_token, contains=True)
    drv.click_label("Connect by IP")
    conn_res = peer_cli.call("wait_connected", timeout=25.0)
    if not conn_res.get("ok"):
        raise RuntimeError(f"Manual connect failed: {conn_res}")
    drv.wait_for_text("UitaLivePeer", timeout=15.0)
    drv.snap("03-connected")
    drv.record("manual-connect-pairing", True, conn_res)

    # 3. Bidirectional encrypted messaging
    res_tx = peer_cli.call("send_text", text="hello-from-uita-peer")
    if not res_tx.get("ok"):
        raise RuntimeError(f"peer send_text failed: {res_tx}")
    drv.wait_for_text("hello-from-uita-peer", timeout=15.0)

    outbound_msg = f"hello-from-{drv.target}"
    drv.wait_for_text("Message", timeout=15.0, auto_scroll=True)
    drv.type_into("Message", outbound_msg, contains=True)
    drv.wait_for_text("Broadcast", timeout=15.0, auto_scroll=True)
    drv.click_label("Broadcast", contains=True)
    res_rx = peer_cli.call("wait_text", contains=outbound_msg, timeout=15.0)
    if not res_rx.get("ok"):
        raise RuntimeError(f"peer wait_text failed: {res_rx}")
    drv.scroll_up()
    drv.wait_for_text(f"echo:{outbound_msg}", timeout=15.0)
    drv.snap("04-messaging")
    drv.record("bidirectional-messaging", True, {"sent": outbound_msg, "peerGot": res_rx.get("text")})

    # 4. File transfer offer -> Reject
    drv.scroll_up()
    offer_reject_res: Dict[str, Any] = {}
    t_rej = threading.Thread(
        target=lambda: offer_reject_res.update(
            peer_cli.call("offer_file", name="uita-reject.bin", size=4096, paceMs=0, timeout=25.0)
        )
    )
    t_rej.start()
    drv.wait_for_text("uita-reject.bin", timeout=15.0)
    drv.snap("05-offer-reject")
    drv.click_label("Reject")
    t_rej.join(timeout=25.0)
    if offer_reject_res.get("outcome") != "rejected":
        raise RuntimeError(f"Expected rejected file offer, got: {offer_reject_res}")
    drv.record("file-transfer-reject", True, offer_reject_res)

    # 5. File transfer offer -> Accept -> Completed (SHA-256 FILE_COMMIT)
    drv.scroll_up()
    offer_acc_res: Dict[str, Any] = {}
    t_acc = threading.Thread(
        target=lambda: offer_acc_res.update(
            peer_cli.call("offer_file", name="uita-accept.bin", size=65536, paceMs=0, timeout=30.0)
        )
    )
    t_acc.start()
    drv.wait_for_text("uita-accept.bin", timeout=15.0)
    drv.click_label("Accept")
    t_acc.join(timeout=30.0)
    if offer_acc_res.get("outcome") != "committed":
        raise RuntimeError(f"Expected committed file offer, got: {offer_acc_res}")
    drv.snap("06-file-committed")
    drv.record("file-transfer-accept-commit", True, offer_acc_res)

    # 6. File transfer offer -> Accept -> Cancel mid-stream
    drv.scroll_up()
    offer_can_res: Dict[str, Any] = {}
    t_can = threading.Thread(
        target=lambda: offer_can_res.update(
            peer_cli.call("offer_file", name="uita-cancel.bin", size=2 * 1024 * 1024, paceMs=120, timeout=30.0)
        )
    )
    t_can.start()
    drv.wait_for_text("uita-cancel.bin", timeout=15.0)
    drv.click_label("Accept")
    drv.wait_for_text("Cancel", timeout=12.0)
    drv.click_label("Cancel", timeout=12.0)
    t_can.join(timeout=30.0)
    if offer_can_res.get("outcome") != "cancelled":
        raise RuntimeError(f"Expected cancelled file offer, got: {offer_can_res}")
    drv.snap("07-file-cancelled")
    drv.record("file-transfer-cancel", True, offer_can_res)

    # 7. Disconnect -> Reconnect recovery
    peer_cli.call("disconnect")
    time.sleep(1.5)
    drv.snap("08-disconnected")
    for _ in range(5):
        if any("connect host" in b["text"].lower() for b in drv.ocr_boxes()):
            break
        drv.scroll_desktop(220, 520, 5)
    drv.type_into("Connect host:port", manual_token, contains=True)
    drv.click_label("Connect by IP")
    reconn = peer_cli.call("wait_connected", timeout=25.0)
    if not reconn.get("ok"):
        raise RuntimeError(f"Reconnect failed: {reconn}")
    peer_cli.call("send_text", text="recovered-after-disconnect")
    drv.wait_for_text("recovered-after-disconnect", timeout=15.0, auto_scroll=True)
    drv.snap("09-reconnected")
    drv.record("disconnect-reconnect-recovery", True, reconn)

    # 8. Clean Stop & teardown via left-column StatusHeader OverflowMenu ("More" -> "Stop kit")
    for _ in range(3):
        drv.scroll_desktop(220, 400, -8)
    try:
        drv.click_label("More", timeout=3.0)
    except Exception:
        # Compose Desktop Skia window exposes no UIA child for IconButton("More");
        # click the overflow icon at the right edge of the 360dp left column on the Desktop-XXXX header row.
        boxes = drv.ocr_boxes()
        hdr = next((b for b in boxes if "desktop-" in b["text"].lower()), None)
        if hdr is None:
            raise RuntimeError("Could not locate Desktop-* header to click overflow menu for Stop kit")
        drv.ui.action("pointer.click", {"x": hdr["x1"] + 335, "y": hdr["cy"]})
        time.sleep(0.4)
    drv.click_label("Stop kit", contains=True)
    drv.wait_for_desktop_stopped(timeout=25.0)
    drv.snap("10-stopped")
    drv.record("clean-stop-teardown", True, "Returned to Setup screen cleanly")


def discover_android_listen_port(adb_serial: str, timeout: float = 25.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        # Authoritative check: inspect listening TCP sockets owned by dev.p2pkit.sample.android's UID.
        uid_out = subprocess.run(
            ["adb", "-s", adb_serial, "shell", "dumpsys package dev.p2pkit.sample.android | grep -E 'userId=|appId='"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        uid_m = re.search(r"(?:userId|appId)=(\d+)", uid_out)
        if uid_m:
            uid = uid_m.group(1)
            for proc_net in ("/proc/net/tcp6", "/proc/net/tcp"):
                tbl = subprocess.run(
                    ["adb", "-s", adb_serial, "shell", f"cat {proc_net}"],
                    capture_output=True,
                    text=True,
                    check=False,
                ).stdout
                for line in tbl.splitlines()[1:]:
                    cols = line.split()
                    if len(cols) >= 8 and cols[3] == "0A" and cols[7] == uid:
                        port_hex = cols[1].split(":")[-1]
                        p = int(port_hex, 16)
                        if 1024 <= p <= 65535:
                            return p
        # Secondary fallback: P2pKit-specific logcat lines only (#644).
        out = subprocess.run(
            ["adb", "-s", adb_serial, "logcat", "-d", "-v", "brief", "-s", "p2pkit:V", "P2pKitLAN:V"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        for pat in (
            r"localTcpPort[=:\s]+(\d{4,5})",
            r"manualConnectionInfo.*port=(\d{4,5})",
            r"server bound:.*port=(\d{4,5})",
        ):
            matches = re.findall(pat, out)
            for m in reversed(matches):
                p = int(m)
                if 1024 <= p <= 65535:
                    return p
        time.sleep(0.5)
    raise TimeoutError("Could not discover Android sample TCP listen port")


def run_android_flow(drv: UiDriver, peer_cli: PeerClient, adb_serial: str) -> None:
    drv.snap("01-setup")
    drv.record("launch-tree", True, {"visibleSample": drv.all_visible_text()[:25]})

    # 1. Start kit on Android
    drv.click_label("Start")
    drv.wait_for_text("Discovered peers", timeout=25.0)
    drv.snap("02-running")
    drv.record("start-kit", True, "Android Room screen active")

    # 2. Forward Android TCP listener port and dial from live secure-v2 peer
    android_port = discover_android_listen_port(adb_serial)
    fwd_port = 47821
    subprocess.run(
        ["adb", "-s", adb_serial, "forward", f"tcp:{fwd_port}", f"tcp:{android_port}"],
        check=True,
    )
    dial_res = peer_cli.call("dial", host="127.0.0.1", port=fwd_port, timeout=25.0)
    if not dial_res.get("ok"):
        raise RuntimeError(f"Dial into Android sample failed (port {android_port}): {dial_res}")
    drv.wait_for_text("Broadcast (1)", timeout=20.0, auto_scroll=True)
    drv.snap("03-connected")
    drv.record("peer-pairing-connected", True, {"androidPort": android_port, **dial_res})

    # 3. Bidirectional encrypted messaging
    peer_cli.call("send_text", text="hello-from-uita-peer")
    drv.wait_for_text("hello-from-uita-peer", timeout=20.0)
    outbound_msg = "hello-from-android"
    drv.wait_for_text("Message", timeout=15.0, auto_scroll=True)
    drv.type_into("Message", outbound_msg, contains=True)
    drv.wait_for_text("Broadcast (", timeout=10.0, auto_scroll=True)
    res_rx: Optional[Dict[str, Any]] = None
    for attempt in range(2):
        drv.click_label("Broadcast (", contains=True)
        try:
            res_rx = peer_cli.call("wait_text", contains=outbound_msg, timeout=10.0 if attempt == 0 else 15.0)
            if res_rx.get("ok"):
                break
        except TimeoutError:
            res_rx = None
            drv.scroll_down()
    if not res_rx or not res_rx.get("ok"):
        raise RuntimeError(f"peer wait_text failed on Android: {res_rx}")
    drv.wait_for_text(f"echo:{outbound_msg}", timeout=15.0)
    drv.snap("04-messaging")
    drv.record("bidirectional-messaging", True, {"sent": outbound_msg, "peerGot": res_rx.get("text")})

    # 4. File transfer offer -> Reject
    offer_reject_res: Dict[str, Any] = {}
    t_rej = threading.Thread(
        target=lambda: offer_reject_res.update(
            peer_cli.call("offer_file", name="uita-reject.bin", size=4096, paceMs=0, timeout=25.0)
        )
    )
    t_rej.start()
    drv.wait_for_text("uita-reject.bin", timeout=20.0, auto_scroll=True)
    drv.snap("05-offer-reject")
    drv.click_label("Reject")
    t_rej.join(timeout=25.0)
    if offer_reject_res.get("outcome") != "rejected":
        raise RuntimeError(f"Expected rejected file offer on Android, got: {offer_reject_res}")
    drv.record("file-transfer-reject", True, offer_reject_res)

    # 5. File transfer offer -> Accept -> Commit (SHA-256)
    offer_acc_res: Dict[str, Any] = {}
    t_acc = threading.Thread(
        target=lambda: offer_acc_res.update(
            peer_cli.call("offer_file", name="uita-accept.bin", size=65536, paceMs=0, timeout=30.0)
        )
    )
    t_acc.start()
    drv.wait_for_text("uita-accept.bin", timeout=20.0, auto_scroll=True)
    drv.click_label("Accept")
    t_acc.join(timeout=30.0)
    if offer_acc_res.get("outcome") != "committed":
        raise RuntimeError(f"Expected committed file offer on Android, got: {offer_acc_res}")
    drv.wait_for_text("saved to", timeout=15.0, auto_scroll=True)
    time.sleep(0.5)
    drv.snap("06-file-committed")
    drv.record("file-transfer-accept-commit", True, offer_acc_res)

    # 6. File transfer offer -> Accept -> Cancel
    offer_can_res: Dict[str, Any] = {}
    t_can = threading.Thread(
        target=lambda: offer_can_res.update(
            peer_cli.call("offer_file", name="uita-cancel.bin", size=2 * 1024 * 1024, paceMs=120, timeout=30.0)
        )
    )
    t_can.start()
    drv.wait_for_text("uita-cancel.bin", timeout=20.0, auto_scroll=True)
    drv.click_label("Accept")
    drv.click_label("Cancel", timeout=12.0)
    t_can.join(timeout=30.0)
    if offer_can_res.get("outcome") != "cancelled":
        raise RuntimeError(f"Expected cancelled file offer on Android, got: {offer_can_res}")
    drv.wait_for_text("cancelled", timeout=15.0, auto_scroll=True)
    time.sleep(0.5)
    drv.snap("07-file-cancelled")
    drv.record("file-transfer-cancel", True, offer_can_res)

    # 7. Disconnect -> Reconnect recovery
    peer_cli.call("disconnect")
    time.sleep(1.5)
    drv.snap("08-disconnected")
    reconn = peer_cli.call("dial", host="127.0.0.1", port=fwd_port, timeout=25.0)
    if not reconn.get("ok"):
        raise RuntimeError(f"Android reconnect failed: {reconn}")
    drv.wait_for_text("Broadcast (1)", timeout=15.0, auto_scroll=True)
    peer_cli.call("send_text", text="recovered-after-disconnect")
    drv.wait_for_text("recovered-after-disconnect", timeout=15.0)
    drv.snap("09-reconnected")
    drv.record("disconnect-reconnect-recovery", True, reconn)

    # 8. Clean Stop via Kit options overflow menu (scroll back to top header)
    for _ in range(6):
        drv.scroll_up()
    drv.click_label("Kit options")
    drv.click_label("Stop kit", contains=True)
    drv.wait_for_text("Start", timeout=20.0)
    drv.snap("10-stopped")
    drv.record("clean-stop-teardown", True, "Android returned to Setup screen cleanly")


def run_ios_x86sim_flow(drv: UiDriver, peer_cli: PeerClient, peer_info: Dict[str, Any]) -> None:
    drv.wait_for_text("DEVELOPMENT MODE", timeout=30.0)
    drv.wait_for_text("Start", timeout=15.0)
    drv.wait_for_non_black_frame(timeout=30.0)
    drv.snap("01-launch")
    drv.record("launch-tree", True, {"visibleSample": drv.all_visible_text()[:25]})

    # 1. Start kit on iOS
    drv.click_label("Start")
    port_text = drv.wait_for_text("localTcpPort:", timeout=30.0)
    time.sleep(2.5)
    drv.snap("02-running")
    drv.record("start-kit", True, {"portLabel": port_text})

    def dial_ios_manual_peer(phase_label: str) -> Dict[str, Any]:
        conn_res: Optional[Dict[str, Any]] = None
        for strategy in ("native", "touch", "pointer"):
            drv.tap_ios_button_reliably("Dial manual peer", strategy=strategy)
            try:
                conn_res = peer_cli.call("wait_connected", timeout=10.0)
                if conn_res.get("ok"):
                    return conn_res
            except TimeoutError:
                conn_res = None
        raise RuntimeError(f"iOS {phase_label} failed after native/touch/pointer retries: {conn_res}")

    # 2. Manual Host / Port / Pairing QR connect to live secure-v2 peer
    drv.type_into("Host", str(peer_info["host"]), contains=True)
    drv.type_into("Port", str(peer_info["port"]), contains=False)
    drv.type_into("Peer pairing QR", str(peer_info["pairingQr"]), contains=True)
    drv.dismiss_ios_keyboard()
    conn_res = dial_ios_manual_peer("manual connect")
    drv.wait_for_text("UitaLivePeer", timeout=20.0)
    drv.ensure_ios_text_visible("Sessions (1, 1 connected)", timeout=20.0)
    time.sleep(2.5)
    drv.snap("03-connected")
    drv.record("manual-connect-pairing", True, conn_res)

    # 3. Bidirectional encrypted messaging (inbound + outbound via prefilled draft)
    peer_cli.call("send_text", text="hello-from-uita-peer")
    drv.wait_for_text("hello-from-uita-peer", timeout=20.0, auto_scroll=True)
    res_rx: Optional[Dict[str, Any]] = None
    for strategy in ("native", "touch", "pointer"):
        drv.tap_ios_button_reliably("Send all (1)", strategy=strategy)
        try:
            res_rx = peer_cli.call("wait_text", contains="hi from iPhone", timeout=10.0)
            if res_rx.get("ok"):
                break
        except TimeoutError:
            res_rx = None
    if not res_rx or not res_rx.get("ok"):
        raise RuntimeError(f"peer wait_text failed on iOS: {res_rx}")
    time.sleep(2.0)
    drv.snap("04-messaging")
    drv.record("bidirectional-messaging", True, {"peerGot": res_rx.get("text")})

    # 4. File transfer offer -> Reject
    offer_reject_res: Dict[str, Any] = {}
    t_rej = threading.Thread(
        target=lambda: offer_reject_res.update(
            peer_cli.call("offer_file", name="uita-reject.bin", size=4096, paceMs=0, timeout=25.0)
        )
    )
    t_rej.start()
    drv.ensure_ios_text_visible("uita-reject.bin", timeout=20.0)
    time.sleep(2.0)
    drv.snap("05-offer-reject")
    drv.tap_ios_button_reliably("Reject", wait_disappear=True)
    t_rej.join(timeout=25.0)
    if offer_reject_res.get("outcome") != "rejected":
        raise RuntimeError(f"Expected rejected file offer on iOS, got: {offer_reject_res}")
    drv.record("file-transfer-reject", True, offer_reject_res)

    # 5. File transfer offer -> Accept -> Commit (SHA-256)
    offer_acc_res: Dict[str, Any] = {}
    t_acc = threading.Thread(
        target=lambda: offer_acc_res.update(
            peer_cli.call("offer_file", name="uita-accept.bin", size=65536, paceMs=0, timeout=30.0)
        )
    )
    t_acc.start()
    drv.ensure_ios_text_visible("uita-accept.bin", timeout=20.0)
    drv.tap_ios_button_reliably("Accept", wait_disappear=True)
    t_acc.join(timeout=30.0)
    if offer_acc_res.get("outcome") != "committed":
        raise RuntimeError(f"Expected committed file offer on iOS, got: {offer_acc_res}")
    drv.ensure_ios_text_visible("Documents/P2pKitInbox/uita-accept.bin", timeout=20.0)
    time.sleep(2.5)
    drv.snap("06-file-committed")
    drv.record("file-transfer-accept-commit", True, offer_acc_res)

    # 6. File transfer offer -> Accept -> Cancel mid-stream (#637)
    offer_can_res: Dict[str, Any] = {}
    t_can = threading.Thread(
        target=lambda: offer_can_res.update(
            peer_cli.call("offer_file", name="uita-cancel.bin", size=2 * 1024 * 1024, paceMs=180, timeout=45.0)
        )
    )
    t_can.start()
    drv.ensure_ios_text_visible("uita-cancel.bin", timeout=20.0)
    drv.tap_ios_button_reliably("Accept", wait_disappear=True)
    drv.wait_for_ios_button("Cancel", timeout=15.0)
    drv.tap_ios_button_reliably("Cancel", wait_disappear=True)
    t_can.join(timeout=45.0)
    if offer_can_res.get("outcome") != "cancelled":
        raise RuntimeError(f"Expected cancelled file offer on iOS, got: {offer_can_res}")
    drv.ensure_ios_text_visible("Cancelled:", timeout=15.0)
    time.sleep(2.5)
    drv.snap("07-file-cancelled")
    drv.record("file-transfer-cancel", True, offer_can_res)

    # 7. Disconnect -> Reconnect recovery
    peer_cli.call("disconnect")
    drv.wait_for_text("Sessions (0, 0 connected)", timeout=15.0)
    time.sleep(2.5)
    drv.snap("08-disconnected")
    reconn = dial_ios_manual_peer("reconnect")
    peer_cli.call("send_text", text="recovered-after-disconnect")
    drv.wait_for_text("recovered-after-disconnect", timeout=20.0, auto_scroll=True)
    time.sleep(2.5)
    drv.snap("09-reconnected")
    drv.record("disconnect-reconnect-recovery", True, reconn)

    # 8. Clean Stop — scroll back to headerSection so Status: Stopped, Start, and cleared debug are visible
    drv.tap_ios_button_reliably("Stop", wait_disappear=True)
    drv.wait_for_text("Start", timeout=20.0)
    for _ in range(8):
        node = drv.find_node(contains="DEVELOPMENT MODE")
        center = node_center(node) if node is not None else None
        if center is not None and center[1] >= 100:
            break
        drv.scroll_up()
    drv.wait_for_text("Status: Stopped", timeout=15.0)
    time.sleep(2.5)
    drv.snap("10-stopped")
    drv.record("clean-stop-teardown", True, "iOS sample stopped cleanly")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=["desktop-linux", "desktop-windows", "android", "ios-x86sim"], required=True)
    parser.add_argument("--uita-sdk-dir", required=True)
    parser.add_argument("--runner-temp", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--peer-control-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--adb-serial", default="emulator-5554")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(Path(args.uita_sdk_dir).resolve()))
    from ui_sdk import LiveUI  # noqa: E402

    report: Dict[str, Any] = {
        "target": args.target,
        "status": "FAILED",
        "steps": [],
        "error": None,
    }
    ui: Optional[Any] = None
    drv: Optional[UiDriver] = None
    peer_cli = PeerClient(Path(args.peer_control_dir))
    try:
        peer_info = peer_cli.wait_ready(timeout=45.0)
        conn_file = wait_for_connection(Path(args.runner_temp), timeout=360.0)
        ui = LiveUI.open(conn_file, Path(args.token_file))
        ident = ui.identify()
        caps = ui.capabilities()
        report["session"] = {
            "target": ident.get("target"),
            "transport": ident.get("transport"),
            "commandsCount": len(caps.get("commands", [])),
        }
        drv = UiDriver(ui, out_dir, args.target, adb_serial=args.adb_serial)
        if args.target in ("desktop-linux", "desktop-windows"):
            run_desktop_flow(drv, peer_cli, peer_info)
        elif args.target == "android":
            run_android_flow(drv, peer_cli, args.adb_serial)
        elif args.target == "ios-x86sim":
            run_ios_x86sim_flow(drv, peer_cli, peer_info)
        report["steps"] = drv.steps
        report["status"] = "PASSED"
        return 0
    except Exception as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        if ui is not None:
            try:
                raw = ui.screenshot()
                png = raw["png"] if isinstance(raw, dict) else raw
                (out_dir / "failure.png").write_bytes(png)
            except Exception:
                pass
            try:
                (out_dir / "failure-tree.json").write_text(
                    json.dumps(ui.inspect(limit=500), indent=2), encoding="utf-8"
                )
            except Exception:
                pass
        print(f"[UITA:{args.target}] FATAL: {report['error']}", file=sys.stderr, flush=True)
        return 1
    finally:
        if drv is not None:
            report["steps"] = drv.steps
        try:
            peer_cli.call("quit", timeout=5.0)
        except Exception:
            pass
        (out_dir / "uita-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if ui is not None:
            try:
                ui.close_session()
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
