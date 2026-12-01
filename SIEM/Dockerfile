FROM python:3.11-slim

WORKDIR /SIEM
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY siem_server.py .

EXPOSE 8514/udp 8001
CMD ["uvicorn", "siem_server:app", "--host", "0.0.0.0", "--port", "8001"]