# Network Packet Sniffer and Analyzer

A comprehensive network packet sniffing and analysis tool with real-time geolocation visualization, built with Python, Django, and modern web technologies.

## 🌟 Features

- **Real-time Packet Capture**: Monitor and analyze network traffic in real-time
- **Geolocation Mapping**: Visualize packet origins on an interactive world map
- **Attack Detection**: Identify potential security threats and DoS attacks
- **Dashboard**: Intuitive web interface with live statistics and visualizations
- **Simulation Tools**: Simulate various network attacks for testing and analysis
- **Blacklisting**: Configure country-based IP blacklisting

## 🛠 Prerequisites

- Python 3.8+
- GeoLite2 City Database (free version available from MaxMind)
- Redis (for WebSocket support)

## 🚀 Installation

1. Create and activate a virtual environment:
   ```bash
   python -m venv venv
   .\venv\Scripts\activate  # On Windows
   ```

2. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Set up the database:
   ```bash
   python manage.py migrate
   ```

4. Download the GeoLite2 City database (MMDB format) and place it in the `geoip` directory:
   ```
   packet-final/
   ├── geoip/
   │   └── GeoLite2-City.mmdb  # Download from MaxMind
   ```

5. Start the development server:
   ```bash
   daphne -b 0.0.0.0 -p 8000 packet.asgi:application
   ```

6. Access the application at `http://localhost:8000`

## ⚙️ Configuration

### Environment Variables

Create a `.env` file in the project root with the following variables:

```env
DEBUG=True
SECRET_KEY=your-secret-key
ALLOWED_HOSTS=localhost,127.0.0.1
```

### GeoIP Configuration

Ensure your GeoIP database is properly configured in `packet/settings.py`:

```python
GEOIP_PATH = os.path.join(BASE_DIR, 'geoip')
```

## 🖥️ Usage

### Starting the Packet Sniffer

1. Navigate to the web interface
2. Click on "Start Capture" to begin monitoring network traffic
3. View real-time packet data 

## 📁 Project Structure

```
packet-final/
├── capture/               # Main app for packet capture and analysis
│   ├── management/
│   ├── migrations/
│   ├── templates/
│   ├── __init__.py
│   ├── admin.py
│   ├── apps.py
│   ├── geo.py            # GeoIP integration
│   ├── models.py         # Database models
│   ├── sniffer.py        # Core packet sniffing logic
│   └── views.py          # API and view logic
├── anomly/               # Anomaly detection
├── packet/               # Project settings
├── static/               # Static files
├── templates/            # Base templates
├── .env                  # Environment variables
├── manage.py
├── requirements.txt
└── README.md
```

## 🌐 API Endpoints

- `GET /api/packets/` - Get recent packets
- `GET /api/packets/geo/` - Get geolocated packets for the map
- `POST /api/capture/start/` - Start packet capture
- `POST /api/capture/stop/` - Stop packet capture
- `GET /api/status/` - Get capture status


