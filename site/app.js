(() => {
  "use strict";

  const pipeline = document.getElementById("pipeline");
  const runButton = document.getElementById("run");
  const output = document.getElementById("output");
  const status = document.getElementById("status");
  const versionLabel = document.getElementById("version-label");

  pipeline.value = `input {
  stdin { }
}

filter {
  mutate {
    add_field => {
      "[test]" => "foo"
    }
  }
}

output {
}
`;

  if (versionLabel) {
    versionLabel.textContent = "Loading version…";
    fetch("version.txt", { cache: "no-cache" })
      .then((response) => {
        if (!response.ok) {
          throw new Error(`Could not load version metadata (HTTP ${response.status}).`);
        }
        return response.text();
      })
      .then((version) => {
        const label = version.trim();
        if (label) {
          versionLabel.textContent = label;
        }
      })
      .catch(() => {
        versionLabel.textContent = "Version unavailable";
      });
  }

  function setStatus(message, isError = false) {
    status.textContent = message;
    status.classList.toggle("error", isError);
  }

  function appendConsoleOutput(args) {
    const line = args.map((value) => String(value)).join(" ");
    output.textContent += `${line}\n`;
  }

  runButton.addEventListener("click", async () => {
    if (runButton.disabled) {
      return;
    }
    const input = pipeline.value;
    if (!input.trim()) {
      setStatus("Enter a Logstash pipeline first.", true);
      return;
    }
    if (typeof globalThis.Go === "undefined") {
      setStatus("The WASM runtime could not be loaded.", true);
      return;
    }

    runButton.disabled = true;
    output.textContent = "";
    setStatus("Running Baffo…");

    const originalLog = console.log;
    const originalError = console.error;
    console.log = (...args) => appendConsoleOutput(args);
    console.error = (...args) => appendConsoleOutput(args);

    try {
      const go = new globalThis.Go();
      let exitCode = 0;
      go.argv = [
        "baffo",
        "transpile",
        "--inline=true",
        "--log_level=error",
      ];
      go.exit = (code) => {
        if (code !== 0) {
          globalThis.fs.writeSync(2, new TextEncoder().encode("\n"));
        }
        exitCode = code;
      };

      const response = await fetch("app.wasm", { cache: "no-cache" });
      if (!response.ok) {
        throw new Error(`Could not load app.wasm (HTTP ${response.status}).`);
      }
      const bytes = await response.arrayBuffer();
      const result = await WebAssembly.instantiate(bytes, go.importObject);
      // Avoid Go's WASM argv bootstrap limit for large pipeline documents.
      globalThis.baffoWASMInput = input;
      await go.run(result.instance);

      if (exitCode !== 0) {
        throw new Error(`Baffo exited with status ${exitCode}.`);
      }
      if (output.textContent.trim()) {
        setStatus("Transpilation complete.");
      } else {
        output.textContent = "No output.";
        setStatus("Transpilation complete.");
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setStatus("Transpilation failed.", true);
      output.textContent += `${output.textContent ? "\n" : ""}${message}`;
    } finally {
      delete globalThis.baffoWASMInput;
      console.log = originalLog;
      console.error = originalError;
      runButton.disabled = false;
    }
  });
})();
