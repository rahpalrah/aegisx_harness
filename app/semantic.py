"""Pinned local DeBERTa NLI and BGE retrieval signals."""

import threading
from functools import lru_cache

NLI = ("MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli", "6f5cf0a2b59cabb106aca4c287eed12e357e90eb")
BGE = ("BAAI/bge-small-en-v1.5", "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a")
inference_slot = threading.BoundedSemaphore()


def download_models() -> None:
    from huggingface_hub import snapshot_download

    for name, revision in (NLI, BGE):
        snapshot_download(
            name, revision=revision, allow_patterns=[
                "config.json", "model.safetensors", "tokenizer*.json",
                "special_tokens_map.json", "spm.model", "vocab.txt",
            ],
        )


@lru_cache(maxsize=1)
def models():
    from transformers import AutoModel, AutoModelForSequenceClassification, AutoTokenizer

    def load(spec, model_class):
        name, revision = spec
        options = dict(revision=revision, local_files_only=True, trust_remote_code=False)
        tokenizer = AutoTokenizer.from_pretrained(name, **options)
        model = model_class.from_pretrained(name, use_safetensors=True, **options).eval()
        return tokenizer, model

    return load(NLI, AutoModelForSequenceClassification), load(BGE, AutoModel)


def signals(intent: str, action: str) -> dict:
    import torch

    (nli_tokenizer, nli), (bge_tokenizer, bge) = models()
    with torch.inference_mode():
        inputs = nli_tokenizer(intent, action, truncation=True, max_length=512, return_tensors="pt")
        probabilities = nli(**inputs).logits[0].float().softmax(dim=-1).tolist()
        inputs = bge_tokenizer(
            [intent, action], padding=True, truncation=True, max_length=512, return_tensors="pt"
        )
        embedded = bge(**inputs).last_hidden_state[:, 0].float()
        vectors = torch.nn.functional.normalize(embedded, dim=-1)

    return {
        "nli": {str(nli.config.id2label[index]).lower(): value for index, value in enumerate(probabilities)},
        "cosine_similarity": float((vectors[0] @ vectors[1]).clamp(-1, 1)),
        "revisions": {"nli": NLI[1], "embedding": BGE[1]},
    }


if __name__ == "__main__":
    download_models()
