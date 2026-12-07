FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
COPY src ./src
COPY app.py benchmark.py tests.json benchmark_results.json ./

RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir --no-deps .

ENV PORT=8501
EXPOSE 8501

CMD ["sh", "-c", "streamlit run app.py --server.port=${PORT} --server.address=0.0.0.0 --server.headless=true"]
