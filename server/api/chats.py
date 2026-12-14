from fastapi import APIRouter, Depends, Response

from server.api.dependencies import current_user, history_service
from server.schemas.input import ChatPatch

router = APIRouter(prefix="/chats", tags=["history"])


@router.get("", summary="My chats, most recent first")
def list_chats(user: dict = Depends(current_user)):
    return history_service.chats(user["username"])


@router.get("/{chat_id}", summary="A chat with its extractions")
def get_chat(chat_id: int, user: dict = Depends(current_user)):
    return history_service.chat(user["username"], chat_id)


@router.patch("/{chat_id}", summary="Rename a chat")
def rename_chat(chat_id: int, body: ChatPatch, user: dict = Depends(current_user)):
    return history_service.rename(user["username"], chat_id, body.title)


@router.delete("/{chat_id}", status_code=204, summary="Delete a chat and its extractions")
def delete_chat(chat_id: int, user: dict = Depends(current_user)):
    history_service.delete_chat(user["username"], chat_id)
    return Response(status_code=204)
