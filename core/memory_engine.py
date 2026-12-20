"""
Volatility 3 Memory Extraction Engine.
Executes Volatility 3 plugins against real .mem, .raw, .vmem, and .dmp physical memory images,
extracting windows.pslist, windows.malfind, and windows.netscan into structured JSON artifacts.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from parsers.memory_parser import MemoryArtifactCollection, MemoryParser
from core.config import get_logger

logger = get_logger("aegis_dfir.memory_engine")


def find_volatility_cli() -> Optional[Path]:
    """Locates the Volatility 3 executable dynamically on the system."""
    candidates = [
        Path(sys.executable).resolve().parent / "Scripts" / "vol.exe",
        Path(sys.executable).resolve().parent / "vol",
        Path(sys.prefix) / "Scripts" / "vol.exe",
        Path(sys.prefix) / "bin" / "vol",
    ]
    for p in candidates:
        if p.exists():
            return p
    which_path = shutil.which("vol.exe") or shutil.which("vol")
    return Path(which_path) if which_path else None


class VolatilityMemoryEngine:
    """
    Automated execution engine that wraps Volatility 3 CLI to analyze
    raw .mem physical memory dumps and produce Aegis-DFIR compatible artifacts.
    """
    def __init__(self, memory_image_path: Union[str, Path]):
        self.image_path = Path(memory_image_path).resolve()
        if not self.image_path.exists():
            raise FileNotFoundError(f"Memory dump not found: {self.image_path}")
        self.vol_cli = find_volatility_cli()

    def run_plugin(self, plugin_name: str, timeout: int = 300, offline: bool = False) -> List[Dict[str, Any]]:
        """
        Executes a Volatility 3 plugin (e.g., windows.pslist, windows.malfind, windows.netscan)
        with JSON output renderer (-r json).
        """
        if self.vol_cli:
            cmd = [str(self.vol_cli), "-f", str(self.image_path), "-r", "json"]
        else:
            # Fallback to python module invocation
            cmd = [
                sys.executable,
                "-c",
                "import sys, volatility3.cli; sys.argv = ['vol'] + sys.argv[1:]; volatility3.cli.main()",
                "-f",
                str(self.image_path),
                "-r",
                "json",
            ]

        if offline:
            cmd.append("--offline")

        cmd.append(plugin_name)

        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if res.returncode != 0 and not res.stdout:
                raise RuntimeError(f"Volatility 3 error ({plugin_name}): {res.stderr}")

            # Parse JSON output from stdout
            output_text = res.stdout.strip()
            # If stdout contains non-JSON banners before the JSON block, locate the first '[' or '{'
            json_start = min(
                [output_text.find("[") if output_text.find("[") != -1 else len(output_text),
                 output_text.find("{") if output_text.find("{") != -1 else len(output_text)]
            )
            if json_start < len(output_text):
                clean_json = output_text[json_start:]
                parsed = json.loads(clean_json)
                return parsed if isinstance(parsed, list) else parsed.get("rows", [parsed])
            return []
        except subprocess.TimeoutExpired:
            raise TimeoutError(f"Volatility 3 plugin '{plugin_name}' timed out after {timeout}s.")
        except json.JSONDecodeError as e:
            raise ValueError(f"Failed to decode Volatility JSON output: {e}\nRaw: {res.stdout[:200]}")

    def analyze_full_memory(self, output_dir: Optional[Union[str, Path]] = None) -> MemoryArtifactCollection:
        """
        Runs the core DFIR memory triage triage suite:
        - windows.pslist
        - windows.malfind
        - windows.netscan
        and returns an assembled MemoryArtifactCollection.
        """
        out_dir = Path(output_dir) if output_dir else self.image_path.parent
        out_dir.mkdir(parents=True, exist_ok=True)

        parser = MemoryParser()

        # Run windows.pslist
        try:
            pslist_data = self.run_plugin("windows.pslist")
            pslist_file = out_dir / f"{self.image_path.stem}_pslist.json"
            with open(pslist_file, "w", encoding="utf-8") as f:
                json.dump(pslist_data, f, indent=2)
            parser.load_pslist(pslist_data)
        except Exception as e:
            logger.warning("Volatility pslist extraction notice: %s", e)

        # Run windows.malfind
        try:
            malfind_data = self.run_plugin("windows.malfind")
            malfind_file = out_dir / f"{self.image_path.stem}_malfind.json"
            with open(malfind_file, "w", encoding="utf-8") as f:
                json.dump(malfind_data, f, indent=2)
            parser.load_malfind(malfind_data)
        except Exception as e:
            logger.warning("Volatility malfind extraction notice: %s", e)

        # Run windows.netscan
        try:
            netscan_data = self.run_plugin("windows.netscan")
            netscan_file = out_dir / f"{self.image_path.stem}_netscan.json"
            with open(netscan_file, "w", encoding="utf-8") as f:
                json.dump(netscan_data, f, indent=2)
            parser.load_netscan(netscan_data)
        except Exception as e:
            logger.warning("Volatility netscan extraction notice: %s", e)

        return parser.artifacts

