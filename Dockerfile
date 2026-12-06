# Official image that already has Python 3.13
FROM python:3.13-slim

# Working folder inside the image
WORKDIR /app

# Copy ONLY the package list in first
COPY requirements.txt .

# Install packages
RUN pip install --no-cache-dir -r requirements.txt

# Copy code in
COPY *.py ./

# What runs when the container starts
CMD ["python", "ingest.py"]
