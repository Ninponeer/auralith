FROM python:3.11-slim

WORKDIR /app

RUN pip install pycryptodome

COPY oracle.py .

EXPOSE 5000

CMD ["python", "oracle.py"]