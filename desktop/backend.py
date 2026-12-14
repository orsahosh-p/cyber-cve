"""The model inside the app: llama.cpp with Metal, the same GGUF weights Ollama uses on the server."""
import json
import threading
from pathlib import Path

from llama_cpp import Llama, LlamaGrammar

from engine.exceptions import LLMInvalidResponseError

CHAT_CTX = 8192       # as num_ctx on the server
EMBED_CTX = 2048      # nomic-embed-text was trained with 2048 tokens
MAX_ANSWER = 1024


def chatml(messages: list[dict]) -> str:
    """The prompt Ollama builds for qwen3 with think=False (its template, written out)."""
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    rest = [m for m in messages if m["role"] != "system"]
    last_user = max(i for i, m in enumerate(rest) if m["role"] == "user")

    parts = [f"<|im_start|>system\n\n{system.strip()}<|im_end|>\n"] if system else []
    for i, m in enumerate(rest):
        if m["role"] == "user":
            suffix = " /no_think" if i == last_user else ""
            parts.append(f"<|im_start|>user\n{m['content']}{suffix}<|im_end|>\n")
        else:
            parts.append(f"<|im_start|>assistant\n{m['content']}<|im_end|>\n")
    parts.append("<|im_start|>assistant\n<think>\n\n</think>\n\n")
    return "".join(parts)


class LlamaCppBackend:

    def __init__(self, chat_model: Path, embed_model: Path):
        self.chat_model = chat_model
        self.embed_model = embed_model
        self.lock = threading.Lock()
        self.grammars = {}
        self._chat = None
        self._embed = None

    def load(self):
        with self.lock:
            if self._embed is None:
                self._embed = Llama(str(self.embed_model), embedding=True, n_ctx=EMBED_CTX, n_batch=EMBED_CTX,
                                    n_ubatch=EMBED_CTX, n_gpu_layers=-1, pooling_type=1, verbose=False)
            if self._chat is None:
                self._chat = Llama(str(self.chat_model), n_ctx=CHAT_CTX, n_batch=512, n_gpu_layers=-1,
                                   flash_attn=True, verbose=False)

    @property
    def loaded(self) -> bool:
        return self._chat is not None and self._embed is not None

    def grammar(self, schema) -> LlamaGrammar | None:
        if schema == "json":
            return LlamaGrammar.from_string(_JSON_GRAMMAR, verbose=False)
        key = json.dumps(schema, sort_keys=True)
        if key not in self.grammars:
            self.grammars[key] = LlamaGrammar.from_json_schema(json.dumps(schema), verbose=False)
        return self.grammars[key]

    def chat(self, messages: list[dict], schema) -> str:
        self.load()
        prompt = chatml(messages)
        tokens = self._chat.tokenize(prompt.encode(), add_bos=False, special=True)
        if len(tokens) + MAX_ANSWER > CHAT_CTX:
            raise LLMInvalidResponseError("The description and its examples are too long for the model")

        out = self._chat.create_completion(tokens, max_tokens=MAX_ANSWER, temperature=0, repeat_penalty=1.0,
                                           grammar=self.grammar(schema), stop=["<|im_end|>"])
        self._chat.reset()
        return out["choices"][0]["text"]

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.load()
        return [self._embed.embed(text, normalize=True, truncate=True) for text in texts]


_JSON_GRAMMAR = r'''
root   ::= object
value  ::= object | array | string | number | ("true" | "false" | "null") ws
object ::= "{" ws ( string ":" ws value ("," ws string ":" ws value)* )? "}" ws
array  ::= "[" ws ( value ("," ws value)* )? "]" ws
string ::= "\"" ( [^"\\\x7F\x00-\x1F] | "\\" (["\\/bfnrt] | "u" [0-9a-fA-F]{4}) )* "\"" ws
number ::= ("-"? ([0-9] | [1-9] [0-9]{0,15})) ("." [0-9]+)? ([eE] [-+]? [0-9] [1-9]{0,15})? ws
ws ::= | " " | "\n" [ \t]{0,20}
'''
