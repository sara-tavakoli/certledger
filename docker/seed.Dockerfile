FROM python:3.12-slim
WORKDIR /app
COPY cli/ cli/
RUN pip install --no-cache-dir ./cli
COPY demo/samples/ demo/samples/
ENTRYPOINT ["python", "-m", "certledger.demo"]
