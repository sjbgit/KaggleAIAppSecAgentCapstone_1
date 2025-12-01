// Threat Modeling Agent - Main JavaScript

class ThreatModelingApp {
    constructor() {
        this.apiBase = '';
        this.currentSession = null;
    }

    // Fetch all sessions
    async getSessions() {
        try {
            const response = await fetch('/api/sessions');
            const data = await response.json();
            const sessions = data.sessions || [];
            
            // Flatten nested analysis_result for each session if it exists
            return sessions.map(session => {
                if (session.analysis_result) {
                    return {
                        session_id: session.session_id,
                        created_at: session.created_at,
                        filename: session.filename,
                        status: session.status,
                        ...session.analysis_result
                    };
                }
                return session;
            });
        } catch (error) {
            console.error('Error fetching sessions:', error);
            return [];
        }
    }

    // Fetch session details
    async getSessionDetails(sessionId) {
        try {
            const response = await fetch(`/api/sessions/${sessionId}`);
            if (!response.ok) throw new Error('Session not found');
            const data = await response.json();
            
            // Flatten the nested structure if analysis_result exists
            if (data.analysis_result) {
                return {
                    session_id: sessionId,
                    created_at: data.created_at,
                    filename: data.filename,
                    status: data.status,
                    ...data.analysis_result
                };
            }
            return data;
        } catch (error) {
            console.error('Error fetching session details:', error);
            throw error;
        }
    }

    // Upload and analyze PDF
    async analyzePDF(file, analysisDepth = 'comprehensive') {
        const formData = new FormData();
        formData.append('file', file);
        formData.append('analysis_depth', analysisDepth);

        const response = await fetch('/api/analyze-pdf', {
            method: 'POST',
            body: formData
        });

        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || 'Analysis failed');
        }

        return await response.json();
    }

    // Get dashboard data
    async getDashboard(sessionId = null) {
        try {
            const url = sessionId ? `/api/dashboard?session_id=${sessionId}` : '/api/dashboard';
            const response = await fetch(url);
            if (!response.ok) throw new Error('Failed to load dashboard');
            return await response.json();
        } catch (error) {
            console.error('Error loading dashboard:', error);
            throw error;
        }
    }

    // Assess risks
    async assessRisks(sessionId) {
        const response = await fetch('/api/assess-risks', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                session_id: sessionId
            })
        });

        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            throw new Error(error.detail || 'Risk assessment failed');
        }
        return await response.json();
    }

    // Assess compliance
    async assessCompliance(sessionId, framework = 'nist') {
        const response = await fetch('/api/assess-compliance', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                session_id: sessionId,
                framework: framework
            })
        });

        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            throw new Error(error.detail || 'Compliance assessment failed');
        }
        return await response.json();
    }

    // Generate report
    async generateReport(sessionId, reportType = 'technical_detailed') {
        const response = await fetch('/api/generate-report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                session_id: sessionId,
                threat_model_id: sessionId,  // Add this for compatibility
                report_type: reportType,
                format: 'json',
                include_charts: true
            })
        });

        if (!response.ok) {
            const error = await response.json().catch(() => ({}));
            throw new Error(error.detail || 'Report generation failed');
        }
        return await response.json();
    }

    // Format date
    formatDate(dateString) {
        const date = new Date(dateString);
        return date.toLocaleString('en-US', {
            year: 'numeric',
            month: 'short',
            day: 'numeric',
            hour: '2-digit',
            minute: '2-digit'
        });
    }

    // Get severity color class
    getSeverityClass(severity) {
        const severityLower = severity?.toLowerCase();
        const map = {
            'critical': 'severity-critical',
            'high': 'severity-high',
            'medium': 'severity-medium',
            'low': 'severity-low',
            'info': 'severity-info',
            'informational': 'severity-info'
        };
        return map[severityLower] || 'severity-info';
    }

    // Get compliance status class
    getComplianceClass(status) {
        const statusLower = status?.toLowerCase();
        if (statusLower?.includes('compliant') && !statusLower?.includes('non')) {
            return 'status-compliant';
        } else if (statusLower?.includes('partial')) {
            return 'status-partial';
        } else {
            return 'status-non-compliant';
        }
    }

    // Calculate risk score color
    getRiskScoreClass(score) {
        if (score >= 7) return 'score-low';
        if (score >= 4) return 'score-medium';
        return 'score-high';
    }

    // Show loading state
    showLoading(elementId) {
        const element = document.getElementById(elementId);
        if (element) {
            element.innerHTML = `
                <div class="loading">
                    <div class="spinner"></div>
                    <p>Loading data...</p>
                </div>
            `;
        }
    }

    // Show error state
    showError(elementId, message) {
        const element = document.getElementById(elementId);
        if (element) {
            element.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon">⚠️</div>
                    <h3>Error Loading Data</h3>
                    <p>${message}</p>
                    <button class="btn btn-primary" onclick="location.reload()">Retry</button>
                </div>
            `;
        }
    }

    // Show empty state
    showEmpty(elementId, icon, title, message) {
        const element = document.getElementById(elementId);
        if (element) {
            element.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon">${icon}</div>
                    <h3>${title}</h3>
                    <p>${message}</p>
                </div>
            `;
        }
    }
}

// Initialize app
const app = new ThreatModelingApp();

// Helper function for progress bars
function updateProgress(elementId, percent) {
    const element = document.getElementById(elementId);
    if (element) {
        element.style.width = `${percent}%`;
    }
}

// Helper function to format numbers
function formatNumber(num) {
    return new Intl.NumberFormat('en-US').format(num);
}

// Helper function to truncate text
function truncateText(text, maxLength = 100) {
    if (!text) return '';
    if (text.length <= maxLength) return text;
    return text.substring(0, maxLength) + '...';
}

// Helper function to escape HTML
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// Export for use in other scripts
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { ThreatModelingApp, app };
}
