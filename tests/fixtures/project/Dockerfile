FROM python:latest
ENV DB_PASSWORD=hunter2
ADD https://example.invalid/tool.tar.gz /opt/
RUN apt-get update && apt-get install curl
RUN curl -sSL https://example.invalid/install.sh | sh
RUN chmod 777 /app
COPY . /app
EXPOSE 22
CMD ["python", "app.py"]
