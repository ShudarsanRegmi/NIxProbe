#!/bin/bash

# NixProbe Backend Startup Script

echo "🚀 Starting NixProbe Backend..."

# Check if we're in the backend directory
if [[ ! -f "main.py" ]]; then
    echo "❌ Please run this script from the backend directory"
    exit 1
fi

# Check if virtual environment exists
if [[ ! -d ".backendvenv" ]]; then
    echo "📦 Creating virtual environment..."
    python3 -m venv .backendvenv
fi

# Install/update dependencies using venv python
echo "📚 Installing dependencies..."
./.backendvenv/bin/pip install -r requirements.txt

# Check if .env file exists
if [[ ! -f ".env" ]]; then
    echo "⚠️  Warning: .env file not found. Please create one from .env.example"
    echo "You need to set your OPENAI_API_KEY in the .env file"
    exit 1
fi

# Start the server
echo "🌟 Starting FastAPI server..."
echo "🔗 API will be available at: http://localhost:8000"
echo "📖 Documentation at: http://localhost:8000/docs"
echo ""
python main.py
