import logging
import smtplib
import threading
from email.message import EmailMessage

from server.config import SMTP_FROM, SMTP_HOST, SMTP_PASSWORD, SMTP_PORT, SMTP_SSL, SMTP_USER

logger = logging.getLogger(__name__)


class EmailService:
    """Plain-text mail over SMTP; without SMTP_HOST the message goes to the log instead."""

    def __init__(self, host: str | None = SMTP_HOST, background: bool = True):
        self.host = host
        self.background = background
        self.outbox: list[dict] = []  # the last messages, for tests and local runs

    @property
    def configured(self) -> bool:
        return bool(self.host)

    def send(self, to: str, subject: str, text: str):
        self.outbox = (self.outbox + [{"to": to, "subject": subject, "text": text}])[-20:]
        if not self.configured:
            logger.warning("SMTP is not configured, e-mail to %s: %s\n%s", to, subject, text)
            return
        if self.background:
            threading.Thread(target=self._deliver, args=(to, subject, text), daemon=True).start()
        else:
            self._deliver(to, subject, text)

    def _deliver(self, to: str, subject: str, text: str):
        message = EmailMessage()
        message["From"] = SMTP_FROM
        message["To"] = to
        message["Subject"] = subject
        message.set_content(text)
        try:
            smtp = smtplib.SMTP_SSL if SMTP_SSL else smtplib.SMTP
            with smtp(self.host, SMTP_PORT, timeout=15) as server:
                if not SMTP_SSL:
                    server.starttls()
                if SMTP_USER:
                    server.login(SMTP_USER, SMTP_PASSWORD or "")
                server.send_message(message)
            logger.info("E-mail sent to %s: %s", to, subject)
        except (OSError, smtplib.SMTPException) as e:
            logger.error("E-mail to %s failed: %s", to, e)
