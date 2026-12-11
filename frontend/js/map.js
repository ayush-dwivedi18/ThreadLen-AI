// ThreadLen AI - Interactive Geolocation Leaflet Map Visualizer

let mapInstance = null;
let markersLayer = null;
let pathLayer = null;

function initCyberMap() {
  const mapElement = document.getElementById('cyber-map');
  if (!mapElement) return;

  if (mapInstance) {
    mapInstance.remove();
  }

  // Create Leaflet Map centered on default global coordinates
  mapInstance = L.map('cyber-map', {
    zoomControl: true,
    attributionControl: false
  }).setView([25, 20], 2);

  // 100% Free OpenStreetMap with cyber dark-mode CSS filter (No API key needed, No watermarks)
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 18,
    className: 'cyber-dark-tiles'
  }).addTo(mapInstance);

  markersLayer = L.layerGroup().addTo(mapInstance);
  pathLayer = L.layerGroup().addTo(mapInstance);
}

function renderGeoJourneyOnMap(geoJourney) {
  if (!mapInstance) {
    initCyberMap();
  }

  markersLayer.clearLayers();
  pathLayer.clearLayers();

  if (!geoJourney || geoJourney.length === 0) return;

  const latLngs = [];

  geoJourney.forEach((node, index) => {
    const lat = node.lat || 0;
    const lng = node.lng || 0;
    latLngs.push([lat, lng]);

    const isOrigin = node.is_attacker_origin || index === 0;
    const color = isOrigin ? '#ef4444' : (index === geoJourney.length - 1 ? '#10b981' : '#06b6d4');

    // Create Cyber Pulsing Marker
    const iconHtml = `
      <div class="cyber-pulse-marker">
        <div class="cyber-pulse-wave" style="border: 2px solid ${color}; background-color: ${color}20;"></div>
        <div class="cyber-pulse-dot" style="background-color: ${color}; box-shadow: 0 0 10px ${color};"></div>
      </div>
    `;

    const customIcon = L.divIcon({
      className: '',
      html: iconHtml,
      iconSize: [24, 24],
      iconAnchor: [12, 12]
    });

    const popupHtml = `
      <div style="font-family: 'JetBrains Mono', monospace; font-size: 11px; padding: 4px;">
        <div style="font-weight: 800; color: ${color}; text-transform: uppercase; margin-bottom: 4px;">
          ${node.type}
        </div>
        <div style="color: #e2e8f0; margin-bottom: 2px;"><strong>IP:</strong> ${node.ip}</div>
        <div style="color: #94a3b8; margin-bottom: 2px;"><strong>Location:</strong> ${node.location}</div>
        <div style="color: #64748b; font-size: 10px;"><strong>ISP:</strong> ${node.isp || 'N/A'}</div>
      </div>
    `;

    const marker = L.marker([lat, lng], { icon: customIcon }).bindPopup(popupHtml);
    markersLayer.addLayer(marker);
  });

  // Draw animated connecting polyline between hops
  if (latLngs.length > 1) {
    const polyline = L.polyline(latLngs, {
      color: '#06b6d4',
      weight: 3,
      opacity: 0.85,
      dashArray: '8, 8',
      lineCap: 'round'
    }).addTo(pathLayer);

    mapInstance.fitBounds(polyline.getBounds(), { padding: [50, 50] });
  } else if (latLngs.length === 1) {
    mapInstance.setView(latLngs[0], 4);
  }
}
