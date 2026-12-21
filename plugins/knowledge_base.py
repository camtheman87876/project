from toolkit import knowledge
NAME = "Attack & Defense Knowledge Base"; CATEGORY = "Learn"
DESCRIPTION = "Explains common attacks, how they work, and how to defend against them."
FIELDS = [{"name": "attack", "label": "Attack", "type": "choice", "choices": sorted(knowledge.ATTACKS)}]

def run(attack):
    e = knowledge.explain(attack)
    return "\n\n".join(f"{k.upper()}:\n{v}" for k, v in e.items())
