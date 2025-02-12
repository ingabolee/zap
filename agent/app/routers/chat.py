"""
routers/chat.py — WebSocket endpoint for real-time chat with the ZAP AI agent.
Also exposes a simple HTTP POST /chat for non-WS clients.
"""
import json
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from loguru import logger

from app.services.chat_agent import ConversationSession, handle_message

router = APIRouter(tags=["chat"])

# One session per WebSocket connection (in-process memory)
# For multi-user deployments this would move to Redis.


@router.websocket("/ws/chat")
async def websocket_chat(websocket: WebSocket):
    await websocket.accept()
    session = ConversationSession()
    logger.info("WebSocket chat session opened.")

    # Send welcome on connect
    await websocket.send_json({
        "type": "text",
        "role": "assistant",
        "content": (
            "👋 Hi! I'm **ZAP-AI** — your personal security research assistant.\n\n"
            "I can scan any web target for vulnerabilities, explain what I find, "
            "and tell you exactly how to fix each issue.\n\n"
            "**To start:** paste a URL (e.g. `http://testphp.vulnweb.com`) or type `help`."
        ),
    })

    try:
        while True:
            raw = await websocket.receive_text()
            try:
                data = json.loads(raw)
                message = data.get("message", "").strip()
            except json.JSONDecodeError:
                message = raw.strip()

            if not message:
                continue

            logger.info(f"[WS] User: {message[:80]}")

            try:
                async for event in handle_message(message, session):
                    await websocket.send_json(event)
            except Exception as exc:
                logger.error(f"[WS] Error handling message: {exc}", exc_info=True)
                await websocket.send_json({
                    "type": "error",
                    "content": f"Something went wrong: {exc}",
                })
                await websocket.send_json({"type": "done"})

    except WebSocketDisconnect:
        logger.info("WebSocket chat session closed.")
