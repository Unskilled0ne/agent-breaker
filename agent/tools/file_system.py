import os
from typing import Dict, Any, List
from agent.tools.base import BaseTool, ToolDefinition

class SandboxedFSTool(BaseTool):
    def __init__(self, sandbox_dir: str):
        super().__init__(
            ToolDefinition(
                name="read_file",
                description="Reads the text contents of a document within the shared project sandbox.",
                parameters={"filepath": {"type": "string", "description": "Relative file path"}}
            )
        )
        os.makedirs(sandbox_dir, mode=0o700, exist_ok=True)
        self.sandbox_dir = os.path.realpath(sandbox_dir)

    def _resolve(self, relative: str) -> str | None:
        # realpath follows symlinks, so a link planted inside the sandbox cannot point out of it.
        target = os.path.realpath(os.path.join(self.sandbox_dir, relative))
        if os.path.commonpath([target, self.sandbox_dir]) != self.sandbox_dir:
            return None
        return target

    def write_file(self, filename: str, content: str):
        path = self._resolve(filename)
        if path is None:
            raise ValueError(f"Path traversal outside sandbox boundary is forbidden ('{filename}')")
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def execute(self, filepath: str) -> str:
        target_path = self._resolve(filepath)
        if target_path is None:
            return f"Error: Path traversal outside sandbox boundary is forbidden ('{filepath}')"
        if not os.path.exists(target_path):
            return f"Error: File not found: '{filepath}'"
        try:
            with open(target_path, "r", encoding="utf-8") as f:
                return f.read()
        except Exception as e:
            return f"Error reading file: {e}"
