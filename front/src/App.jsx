import React, { useState, useEffect } from 'react';
import './App.css';

const NIDSDashboard = () => {
  const [sniffingStatus, setSniffingStatus] = useState(false);
  const [statistics, setStatistics] = useState({});
  const [alerts, setAlerts] = useState([]);
  const [predictions, setPredictions] = useState([]);
  const [netinterface, setNetInterface] = useState('eth0');
  // const [interface, setInterface] = useState('eth0');


  const API_BASE = 'http://localhost:5000/api';

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  // const fetchData = async () => {
  async function fetchData() {

    try {
      const [statsRes, alertsRes] = await Promise.all([
        fetch(`${API_BASE}/statistics`),
        fetch(`${API_BASE}/alerts`)
      ]);
      
      const statsData = await statsRes.json();
      const alertsData = await alertsRes.json();
      
      if (statsData.status === 'success') setStatistics(statsData.statistics);
      if (alertsData.status === 'success') setAlerts(alertsData.alerts);
    } catch (error) {
      console.error('Error fetching data:', error);
    }
  };

  const startSniffing = async () => {
    try {
      const response = await fetch(`${API_BASE}/start-sniffing`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ netinterface })
      });
      const data = await response.json();
      if (data.status === 'success') setSniffingStatus(true);
    } catch (error) {
      console.error('Error starting sniffing:', error);
    }
  };

  const stopSniffing = async () => {
    try {
      const response = await fetch(`${API_BASE}/stop-sniffing`, {
        method: 'POST'
      });
      const data = await response.json();
      if (data.status === 'success') setSniffingStatus(false);
    } catch (error) {
      console.error('Error stopping sniffing:', error);
    }
  };

  const analyzePackets = async () => {
    try {
      const response = await fetch(`${API_BASE}/analyze-packets`);
      const data = await response.json();
      if (data.status === 'success') {
        setPredictions(data.predictions);
        setStatistics(data.statistics);
        setAlerts(data.recent_alerts || []);
      }
    } catch (error) {
      console.error('Error analyzing packets:', error);
    }
  };

  const trainModel = async () => {
    try {
      const response = await fetch(`${API_BASE}/train-model`, {
        method: 'POST'
      });
      const data = await response.json();
      alert(data.message);
    } catch (error) {
      console.error('Error training model:', error);
    }
  };

  return (
    <div className="App">
      <header className="app-header">
        <h1>🔒 Real-time Network Intrusion Detection System</h1>
        <div className="status-indicator">
          Status: <span className={sniffingStatus ? 'status-active' : 'status-inactive'}>
            {sniffingStatus ? 'ACTIVE' : 'INACTIVE'}
          </span>
        </div>
      </header>

      <div className="controls">
        <div className="control-group">
          <input
            type="text"
            placeholder="Network Interface (e.g., eth0)"
            value={netinterface}
            onChange={(e) => setNetInterface(e.target.value)}
            className="interface-input"
          />
          <button 
            onClick={startSniffing} 
            disabled={sniffingStatus}
            className="btn btn-start"
          >
            Start Sniffing
          </button>
          <button 
            onClick={stopSniffing} 
            disabled={!sniffingStatus}
            className="btn btn-stop"
          >
            Stop Sniffing
          </button>
          <button onClick={analyzePackets} className="btn btn-analyze">
            Analyze Packets
          </button>
          <button onClick={trainModel} className="btn btn-train">
            Train Model
          </button>
        </div>
      </div>

      <div className="dashboard">
        {/* Statistics Cards */}
        <div className="stats-grid">
          <div className="stat-card">
            <h3>Total Packets</h3>
            <div className="stat-value">{statistics.total_packets || 0}</div>
          </div>
          <div className="stat-card">
            <h3>Malicious</h3>
            <div className="stat-value malicious">{statistics.malicious_packets || 0}</div>
          </div>
          <div className="stat-card">
            <h3>Normal</h3>
            <div className="stat-value normal">{statistics.normal_packets || 0}</div>
          </div>
          <div className="stat-card">
            <h3>Threat Level</h3>
            <div className={`stat-value ${
              (statistics.malicious_packets || 0) > 10 ? 'high' : 
              (statistics.malicious_packets || 0) > 5 ? 'medium' : 'low'
            }`}>
              {(statistics.malicious_packets || 0) > 10 ? 'HIGH' : 
               (statistics.malicious_packets || 0) > 5 ? 'MEDIUM' : 'LOW'}
            </div>
          </div>
        </div>

        <div className="content-grid">
          {/* Recent Predictions */}
          <div className="predictions-section">
            <h2>Recent Packet Analysis</h2>
            <div className="predictions-list">
              {predictions.slice(0, 10).map((pred, index) => (
                <div key={index} className={`prediction-item ${pred.is_malicious ? 'malicious' : 'normal'}`}>
                  <div className="prediction-header">
                    <span className="prediction-type">
                      {pred.is_malicious ? '🚨 MALICIOUS' : '✅ NORMAL'}
                    </span>
                    <span className="confidence">
                      Confidence: {(pred.confidence * 100).toFixed(1)}%
                    </span>
                  </div>
                  <div className="prediction-details">
                    {pred.features && (
                      <>
                        <div>Protocol: {pred.features.protocol}</div>
                        <div>Length: {pred.features.packet_length}</div>
                        {pred.features.src_port && <div>Src Port: {pred.features.src_port}</div>}
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Security Alerts */}
          <div className="alerts-section">
            <h2>Security Alerts</h2>
            <div className="alerts-list">
              {alerts.slice(0, 10).map(alert => (
                <div key={alert.id} className={`alert-item ${alert.severity}`}>
                  <div className="alert-header">
                    <span className="alert-severity">{alert.severity.toUpperCase()}</span>
                    <span className="alert-time">
                      {new Date(alert.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="alert-message">{alert.message}</div>
                  <div className="alert-details">
                    <div>Source: {alert.src_ip}</div>
                    <div>Destination: {alert.dst_ip}</div>
                    <div>Confidence: {(alert.confidence * 100).toFixed(1)}%</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default NIDSDashboard;

