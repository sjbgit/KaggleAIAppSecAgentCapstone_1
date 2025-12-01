# � Threat Modeling Agent

**Professional-Grade Multi-Agent Threat Modeling System for Enterprise Security Analysis**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-green.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-red.svg)](https://fastapi.tiangolo.com)

> **Capstone Project**: Google/Kaggle Agents Intensive - Enterprise Agents Track  
> **Objective**: Automated threat modeling and security analysis using multi-agent AI system

## 🎯 Project Overview

The Threat Modeling Agent is a comprehensive security analysis platform that leverages multiple specialized AI agents to perform enterprise-grade threat modeling. Built for the Google/Kaggle capstone project, it demonstrates advanced multi-agent coordination, tool integration, and professional security analysis capabilities.

### 🏆 Key Achievements
- ✅ **Multi-Agent Architecture**: 5 specialized agents with orchestrated workflows
- ✅ **Industry Standards**: STRIDE, CVSS v3.1, NIST CSF, OWASP integration
- ✅ **PDF Analysis**: Automated technical specification processing
- ✅ **Web Interface**: Professional demonstration platform
- ✅ **Real-time Intelligence**: CVE database and MITRE ATT&CK integration
- ✅ **Compliance Mapping**: Multi-framework compliance assessment

## 🚀 Quick Start (Capstone Demonstration)

### Prerequisites
- Python 3.11+ 
- Modern web browser
- 2GB RAM minimum

### � **1-Minute Demo Setup**

```bash
# Clone the repository
git clone <repository-url>
cd threat-modeling-agent

# Quick demonstration launch
./deploy.sh demo

# Or manually:
pip install fastapi uvicorn pydantic python-multipart aiofiles
python main.py --mode web
```

**🌐 Access the demo at: [http://localhost:8000](http://localhost:8000)**

### 📄 **PDF Upload Demo**
1. Navigate to the web interface
2. Upload a technical specification PDF
3. Watch the multi-agent system analyze the document
4. Review identified threats, risks, and compliance gaps
5. Generate executive and technical reports

## 🏗️ System Architecture

### Multi-Agent Design
```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│  Threat Agent  │    │   Risk Agent     │    │ Compliance Agent │
│   (STRIDE)      │    │   (CVSS v3.1)    │    │ (NIST/OWASP)    │
└─────────────────┘    └──────────────────┘    └─────────────────┘
         │                       │                       │
         └───────────────────────┼───────────────────────┘
                                 │
                    ┌─────────────────────┐
                    │  Agent Orchestrator │
                    │   (Coordination)    │
                    └─────────────────────┘
                                 │
                    ┌─────────────────────┐    ┌─────────────────┐
                    │ Intelligence Agent  │    │ Reporting Agent │
                    │ (CVE/MITRE)        │    │ (Multi-format)  │
                    └─────────────────────┘    └─────────────────┘
```

### 🤖 **Agent Specifications**

| Agent | Purpose | Key Technologies | Capabilities |
|-------|---------|------------------|--------------|
| **Threat Analysis** | STRIDE methodology implementation | Microsoft STRIDE, Attack vectors | Systematic threat identification |
| **Risk Assessment** | Quantitative risk analysis | CVSS v3.1, Business impact | Risk scoring and prioritization |
| **Compliance** | Framework mapping | NIST CSF, OWASP, ISO 27001 | Multi-framework compliance |
| **Intelligence** | Threat intelligence integration | CVE database, MITRE ATT&CK | Real-time threat feeds |
| **Reporting** | Multi-format reporting | PDF analysis, Dashboard data | Executive and technical reports |

## 🔧 Features & Capabilities

### 📊 **Core Features**
- **PDF Document Analysis**: Automated extraction of system components, data flows, and security requirements
- **STRIDE Threat Modeling**: Comprehensive threat identification across all STRIDE categories  
- **CVSS v3.1 Risk Assessment**: Industry-standard vulnerability scoring with business impact analysis
- **Multi-Framework Compliance**: NIST Cybersecurity Framework, OWASP Top 10, ISO 27001 mapping
- **Real-time Intelligence**: CVE database integration with emerging threat detection
- **Interactive Dashboard**: Real-time visualization of threats, risks, and compliance status

### 🎨 **Web Interface Features**
- **Drag-and-Drop PDF Upload**: Intuitive document analysis interface
- **Real-time Progress Tracking**: Live analysis progress with detailed feedback
- **Interactive Dashboards**: Charts, graphs, and summary cards
- **Multi-format Reports**: JSON, HTML, PDF, and Markdown export
- **RESTful API**: Full programmatic access to all functionality

## 🌐 API Documentation

### Primary Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/analyze-pdf` | Upload and analyze PDF specification |
| `POST` | `/api/analyze-threats` | Perform threat analysis on system |
| `GET` | `/api/dashboard` | Get dashboard visualization data |
| `POST` | `/api/assess-risks` | Perform CVSS risk assessment |
| `POST` | `/api/assess-compliance` | Multi-framework compliance analysis |
| `POST` | `/api/generate-report` | Generate comprehensive reports |

### 📚 **Interactive API Documentation**
- **Swagger UI**: [http://localhost:8000/api/docs](http://localhost:8000/api/docs)
- **ReDoc**: [http://localhost:8000/api/redoc](http://localhost:8000/api/redoc)

## 🎓 Capstone Project Requirements

### ✅ **Multi-Agent System**
- **5 Specialized Agents**: Each with distinct responsibilities
- **Agent Orchestration**: Centralized coordination with workflows  
- **Inter-Agent Communication**: Structured protocol with session management

### ✅ **Tools Integration**
- **Custom Tools**: PDF analysis, CVE lookup, MITRE mapping
- **Built-in Capabilities**: Risk calculation, compliance assessment
- **External APIs**: CVE databases, threat intelligence feeds

### ✅ **Sessions & Memory**
- **Session Management**: UUID-based tracking with persistence
- **Context Preservation**: Multi-request workflow state
- **Analysis History**: Previous results and learning integration

### ✅ **Professional Quality**
- **Enterprise Standards**: Industry frameworks and methodologies
- **Production Ready**: Error handling, logging, monitoring
- **Scalable Design**: Modular architecture for horizontal scaling

## 📁 Project Structure

```
threat-modeling-agent/
├── src/
│   ├── core/              # Core framework and models
│   ├── agents/            # Specialized agent implementations
│   └── api/               # Web service and API endpoints
├── config/                # Configuration management
├── docs/                  # Documentation and guides
├── deployment/            # Container and cloud deployment
├── tests/                 # Comprehensive test suite
├── main.py               # Application entry point
├── deploy.sh             # Quick deployment script
└── README.md             # This file
```

## 🚀 Deployment Options

### Development
```bash
./deploy.sh dev          # Setup development environment
python main.py --mode web --reload
```

### Production
```bash
./deploy.sh docker       # Docker containerization
./deploy.sh cloud        # Cloud deployment options
```

### Demonstration
```bash
./deploy.sh demo         # Quick demo
```

## 📊 Example Output

### Threat Analysis Results
```json
{
  "total_threats": 15,
  "high_severity": 4,
  "stride_distribution": {
    "spoofing": 3,
    "tampering": 2,
    "information_disclosure": 4
  },
  "compliance_score": 0.78
}
```

### Risk Assessment Dashboard
- **Risk Heatmap**: Visual representation of threat severity
- **Compliance Status**: Framework-specific compliance scores
- **Trend Analysis**: Historical risk progression
- **Executive Summary**: Business-focused risk communication

---

**Ready for Capstone Evaluation!** 🎓  
*This system demonstrates enterprise-grade multi-agent AI capabilities for professional cybersecurity analysis.*
