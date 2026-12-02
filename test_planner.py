from pathlib import Path
import sys

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

load_dotenv(ROOT / ".env")

from app.agent.llm import get_planner  # noqa: E402
from app.models.schemas import SanitizedContext  # noqa: E402


def main() -> None:
    planner = get_planner()
    ctx = SanitizedContext(
        url="http://localhost:3000/",
        page_title="Local Demo",
        task="Search",
        elements=[],
        available_user_tokens={},
    )
    action = planner.plan(ctx, "")
    print(action.model_dump())


if __name__ == "__main__":
    main()
