"""
Enhanced Reporting Agent using Google Gemini 2.0 Flash
Implements intelligent report generation and document analysis
"""

import json
import re
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

try:
    from google import genai
    from google.genai import types
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False
    print("Warning: Google GenAI not available. Install with: pip install google-genai")

from src.core.agent_framework import BaseAgent, AgentError
from src.core.config import get_config
from src.core.models import AgentRequest, AgentResponse


class GeminiReportingAgent(BaseAgent):
    """
    Gemini-powered Reporting Agent for intelligent document processing and report generation.

    Capabilities:
    - AI-enhanced PDF analysis and extraction
    - Intelligent report generation
    - Multi-format output generation
    - Executive summary creation
    - Technical documentation synthesis
    """

    def __init__(self, config=None, logger=None):
        """Initialize the Gemini-powered reporting agent."""
        if config is None:
            system_config = get_config()
            config = system_config.reporting_agent

        super().__init__(config, logger)

        if not GEMINI_AVAILABLE:
            raise AgentError(
                "Google GenAI library not available. Please install with: pip install google-genai")

        # Initialize Gemini client
        self._initialize_gemini()

        self.name = "reporting_agent"
        self.description = "Gemini-powered document analysis and report generation specialist"

    def _initialize_gemini(self):
        """Initialize the Gemini client with proper configuration."""
        try:
            # Configure Gemini client
            genai.configure(api_key=self._get_api_key())

            # Initialize the model
            self.model = genai.GenerativeModel(
                model_name="gemini-2.0-flash-exp",
                generation_config=types.GenerationConfig(
                    temperature=0.3,  # Moderate temperature for balanced analysis and creativity
                    top_p=0.9,
                    top_k=40,
                    max_output_tokens=4096,
                    response_mime_type="application/json",
                )
            )

            self.logger.info(
                "Initialized GeminiReportingAgent with model: gemini-2.0-flash-exp")

        except Exception as e:
            self.logger.error(f"Failed to initialize Gemini client: {e}")
            raise AgentError(f"Gemini initialization failed: {e}")

    def _get_api_key(self) -> str:
        """Get API key from environment variables."""
        import os
        api_key = os.getenv('GEMINI_API_KEY') or os.getenv('GOOGLE_API_KEY')
        if not api_key:
            raise AgentError(
                "No Gemini API key found. Please set GEMINI_API_KEY or GOOGLE_API_KEY environment variable.")
        return api_key

    async def process_request(self, request: AgentRequest) -> AgentResponse:
        """Process reporting requests using Gemini AI."""
        try:
            task_type = request.task_type
            input_data = request.input_data

            if task_type == "analyze_document":
                result = await self._analyze_document(input_data)
            elif task_type == "generate_report":
                result = await self._generate_report(input_data)
            elif task_type == "extract_pdf":
                result = await self._extract_pdf_content(input_data)
            elif task_type == "create_summary":
                result = await self._create_executive_summary(input_data)
            else:
                raise AgentError(f"Unsupported task type: {task_type}")

            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=True,
                result=result,
                processing_time=0.0
            )

        except Exception as e:
            self.logger.error(f"Reporting task failed: {str(e)}")
            return AgentResponse(
                request_id=request.request_id,
                agent_name=self.name,
                success=False,
                error=str(e),
                processing_time=0.0
            )

    async def _analyze_document(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Comprehensive document analysis using Gemini AI."""

        document_content = input_data.get("content", "")
        filename = input_data.get("filename", "document")
        analysis_type = input_data.get("analysis_type", "comprehensive")
        analysis_depth = input_data.get("analysis_depth", "standard")

        # Define depth-specific analysis guidance
        depth_guidance = {
            "comprehensive": "Perform exhaustive document analysis with detailed system component extraction, data flow mapping, technology stack identification, and comprehensive threat surface analysis.",
            "standard": "Analyze key system components, data flows, and security-relevant architecture elements with standard detail.",
            "quick": "Focus on Critical system components and immediate security-relevant elements only."
        }

        analysis_instruction = depth_guidance.get(
            analysis_depth, depth_guidance['standard'])

        analysis_prompt = f"""
        You are an expert technical document analyst with deep expertise in cybersecurity, system architecture, and threat modeling.
        
        ANALYSIS DEPTH: {analysis_instruction}
        
        Analyze the following technical document for threat modeling purposes.

        DOCUMENT: {filename}
        ANALYSIS TYPE: {analysis_type}

        DOCUMENT CONTENT:
        {document_content}

        Perform comprehensive document analysis:

        1. DOCUMENT CLASSIFICATION:
           - Document type and purpose
           - Technical domain and scope
           - Audience and classification level
           - Document quality and completeness

        2. SYSTEM ARCHITECTURE EXTRACTION:
           - System components and services
           - Data flows and integrations
           - Technology stack identification
           - Infrastructure elements

        3. SECURITY CONTEXT ANALYSIS:
           - Security requirements mentioned
           - Compliance frameworks referenced
           - Risk considerations documented
           - Security controls described

        4. AI/ML SYSTEM DETECTION:
           - Identify AI/ML components and models
           - Extract training data information
           - Identify inference endpoints
           - Document AI governance aspects

        5. THREAT SURFACE IDENTIFICATION:
           - External interfaces and APIs
           - User interaction points
           - Data processing workflows
           - Integration touchpoints

        6. BUSINESS CONTEXT EXTRACTION:
           - Business objectives and requirements
           - Stakeholder information
           - Regulatory considerations
           - Operational constraints

        Return detailed JSON:
        {{
            "document_analysis": {{
                "filename": "string",
                "analysis_timestamp": "string",
                "document_metadata": {{
                    "document_type": "string",
                    "technical_domain": "string",
                    "estimated_pages": int,
                    "complexity_level": "High/Medium/Low",
                    "completeness_score": float,
                    "quality_assessment": "string"
                }},
                "system_architecture": {{
                    "system_name": "string",
                    "system_description": "string",
                    "system_components": [
                        {{
                            "name": "string",
                            "type": "Application/Database/API/Service/Infrastructure",
                            "description": "string",
                            "technologies": ["string"],
                            "criticality": "High/Medium/Low",
                            "data_classification": "string"
                        }}
                    ],
                    "data_flows": [
                        {{
                            "name": "string",
                            "source": "string",
                            "destination": "string",
                            "data_type": "string",
                            "protocol": "string",
                            "encryption": "string",
                            "authentication": "string"
                        }}
                    ],
                    "technology_stack": {{
                        "programming_languages": ["string"],
                        "frameworks": ["string"],
                        "databases": ["string"],
                        "infrastructure": ["string"],
                        "third_party_services": ["string"]
                    }},
                    "deployment_model": "string",
                    "scalability_requirements": "string"
                }},
                "ai_ml_components": {{
                    "ai_ml_detected": boolean,
                    "ai_ml_systems": [
                        {{
                            "component_name": "string",
                            "ai_type": "LLM/ML Model/AI Service/Chatbot/NLP/Computer Vision",
                            "description": "string",
                            "model_details": "string",
                            "training_data": "string",
                            "inference_method": "string",
                            "ai_governance": "string"
                        }}
                    ],
                    "ai_risk_factors": ["string"],
                    "ai_compliance_requirements": ["string"]
                }},
                "security_context": {{
                    "security_requirements": ["string"],
                    "compliance_frameworks": ["string"],
                    "existing_controls": ["string"],
                    "risk_considerations": ["string"],
                    "security_assumptions": ["string"]
                }},
                "threat_surface": {{
                    "external_interfaces": [
                        {{
                            "interface_name": "string",
                            "interface_type": "API/Web UI/Mobile App/Integration",
                            "access_method": "string",
                            "authentication_required": boolean,
                            "data_sensitivity": "High/Medium/Low"
                        }}
                    ],
                    "attack_vectors": ["string"],
                    "trust_boundaries": ["string"],
                    "sensitive_data_paths": ["string"]
                }},
                "business_context": {{
                    "business_objectives": ["string"],
                    "stakeholders": ["string"],
                    "regulatory_requirements": ["string"],
                    "operational_constraints": ["string"],
                    "business_criticality": "High/Medium/Low"
                }},
                "extracted_information": {{
                    "key_findings": ["string"],
                    "architectural_patterns": ["string"],
                    "integration_points": ["string"],
                    "data_classifications": ["string"]
                }},
                "analysis_confidence": {{
                    "overall_confidence": float,
                    "architecture_confidence": float,
                    "security_confidence": float,
                    "completeness_score": float,
                    "confidence_factors": ["string"]
                }},
                "recommendations": {{
                    "document_improvements": ["string"],
                    "additional_information_needed": ["string"],
                    "threat_modeling_focus_areas": ["string"]
                }}
            }}
        }}
        """

        try:
            response = await self._call_gemini(analysis_prompt)
            return self._parse_analysis_response(response, filename)
        except Exception as e:
            self.logger.error(f"Gemini document analysis failed: {e}")
            return self._fallback_document_analysis(filename, document_content)

    async def _extract_pdf_content(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract and structure content from PDF documents."""

        # Note: This is a simplified version. In a full implementation,
        # you would use proper PDF extraction libraries like PyPDF2, pdfplumber, etc.

        pdf_content = input_data.get("content", "")
        filename = input_data.get("filename", "document.pdf")

        extraction_prompt = f"""
        You are a document processing specialist. Extract and structure key information from this PDF content.

        DOCUMENT: {filename}

        CONTENT:
        {pdf_content}

        Extract structured information:

        1. DOCUMENT METADATA:
           - Title and document type
           - Version and date information
           - Author and organization
           - Document classification

        2. SYSTEM INFORMATION:
           - System/application name
           - System description and purpose
           - Architecture overview
           - Key components

        3. TECHNICAL DETAILS:
           - Technologies mentioned
           - Integrations and dependencies
           - Data flows and interfaces
           - Security measures

        4. BUSINESS CONTEXT:
           - Business requirements
           - Stakeholder information
           - Compliance needs
           - Risk factors

        Return JSON:
        {{
            "pdf_extraction": {{
                "filename": "string",
                "extraction_timestamp": "string",
                "document_metadata": {{
                    "title": "string",
                    "document_type": "string",
                    "version": "string",
                    "date": "string",
                    "author": "string",
                    "organization": "string"
                }},
                "extracted_content": {{
                    "system_name": "string",
                    "system_description": "string",
                    "key_components": ["string"],
                    "technologies_identified": ["string"],
                    "business_context": "string",
                    "security_notes": ["string"]
                }},
                "processing_quality": {{
                    "extraction_confidence": float,
                    "content_completeness": float,
                    "structure_clarity": float
                }}
            }}
        }}
        """

        try:
            response = await self._call_gemini(extraction_prompt)
            return self._parse_extraction_response(response, filename)
        except Exception as e:
            self.logger.error(f"PDF extraction failed: {e}")
            return self._fallback_pdf_extraction(filename)

    async def _generate_report(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive threat modeling reports."""

        analysis_results = input_data.get("analysis_results", {})
        report_type = input_data.get("report_type", "executive")
        audience = input_data.get("audience", "technical")

        report_prompt = f"""
        You are an expert cybersecurity report writer. Generate a comprehensive threat modeling report.

        ANALYSIS RESULTS:
        {json.dumps(analysis_results, indent=2)}

        REPORT TYPE: {report_type}
        TARGET AUDIENCE: {audience}

        Generate a professional report with:

        1. EXECUTIVE SUMMARY:
           - High-level findings and recommendations
           - Business impact assessment
           - Priority actions
           - Risk level summary

        2. TECHNICAL ANALYSIS:
           - Detailed threat findings
           - Attack vector analysis
           - Vulnerability assessment
           - Control effectiveness review

        3. RISK ASSESSMENT:
           - Risk scoring and prioritization
           - Business impact analysis
           - Likelihood assessments
           - Risk treatment recommendations

        4. COMPLIANCE ANALYSIS:
           - Framework compliance status
           - Gap analysis summary
           - Regulatory considerations
           - Compliance roadmap

        5. RECOMMENDATIONS:
           - Immediate actions (0-30 days)
           - Short-term initiatives (1-6 months)
           - Long-term strategy (6+ months)
           - Resource requirements

        6. APPENDICES:
           - Detailed findings table
           - Technical specifications
           - Reference materials
           - Glossary of terms

        Return JSON:
        {{
            "threat_modeling_report": {{
                "report_metadata": {{
                    "report_title": "string",
                    "report_type": "string",
                    "generation_date": "string",
                    "target_audience": "string",
                    "classification": "string"
                }},
                "executive_summary": {{
                    "overview": "string",
                    "key_findings": ["string"],
                    "critical_risks": ["string"],
                    "business_impact": "string",
                    "priority_recommendations": ["string"],
                    "overall_risk_level": "Critical/High/Medium/Low",
                    "confidence_level": "High/Medium/Low"
                }},
                "technical_analysis": {{
                    "system_overview": "string",
                    "architecture_assessment": "string",
                    "threat_landscape": "string",
                    "vulnerability_summary": "string",
                    "attack_vector_analysis": ["string"],
                    "control_effectiveness": "string"
                }},
                "risk_assessment": {{
                    "methodology": "string",
                    "risk_scoring_approach": "string",
                    "high_priority_risks": [
                        {{
                            "risk_id": "string",
                            "risk_title": "string",
                            "risk_score": float,
                            "likelihood": "string",
                            "impact": "string",
                            "business_impact": "string",
                            "treatment_recommendation": "string"
                        }}
                    ],
                    "risk_summary": {{
                        "total_risks": int,
                        "critical_risks": int,
                        "high_risks": int,
                        "medium_risks": int,
                        "low_risks": int
                    }}
                }},
                "compliance_analysis": {{
                    "frameworks_assessed": ["string"],
                    "compliance_summary": [
                        {{
                            "framework": "string",
                            "compliance_percentage": float,
                            "status": "string",
                            "key_gaps": ["string"]
                        }}
                    ],
                    "regulatory_considerations": ["string"],
                    "compliance_roadmap": "string"
                }},
                "recommendations": {{
                    "immediate_actions": [
                        {{
                            "action": "string",
                            "priority": "Critical/High/Medium/Low",
                            "effort": "string",
                            "timeline": "string",
                            "resources": "string",
                            "business_justification": "string"
                        }}
                    ],
                    "short_term_initiatives": [
                        {{
                            "initiative": "string",
                            "objectives": ["string"],
                            "timeline": "string",
                            "budget_estimate": "string"
                        }}
                    ],
                    "long_term_strategy": [
                        {{
                            "strategic_goal": "string",
                            "approach": "string",
                            "timeline": "string",
                            "success_criteria": ["string"]
                        }}
                    ]
                }},
                "appendices": {{
                    "detailed_findings": "Available in full report",
                    "technical_specifications": "Available in technical addendum",
                    "references": ["string"],
                    "glossary": {{"term": "definition"}}
                }},
                "quality_metrics": {{
                    "completeness_score": float,
                    "confidence_level": float,
                    "coverage_assessment": "string",
                    "validation_status": "string"
                }}
            }}
        }}
        """

        try:
            response = await self._call_gemini(report_prompt)
            return self._parse_report_response(response)
        except Exception as e:
            self.logger.error(f"Report generation failed: {e}")
            return self._fallback_report_generation(report_type)

    async def _create_executive_summary(self, input_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create executive summary from analysis results."""

        analysis_data = input_data.get("analysis_data", {})
        focus_areas = input_data.get("focus_areas", [])

        summary_prompt = f"""
        You are an executive communication specialist. Create a concise executive summary for senior leadership.

        ANALYSIS DATA:
        {json.dumps(analysis_data, indent=2)}

        FOCUS AREAS: {', '.join(focus_areas)}

        Create an executive summary that:

        1. Presents key findings in business terms
        2. Highlights critical risks and their business impact
        3. Provides clear, actionable recommendations
        4. Includes resource and timeline estimates
        5. Uses non-technical language appropriate for executives

        Return JSON:
        {{
            "executive_summary": {{
                "summary_title": "string",
                "key_message": "string",
                "business_context": "string",
                "critical_findings": [
                    {{
                        "finding": "string",
                        "business_impact": "string",
                        "urgency_level": "Immediate/High/Medium/Low"
                    }}
                ],
                "risk_overview": {{
                    "overall_risk_level": "Critical/High/Medium/Low",
                    "top_risks": ["string"],
                    "potential_impact": "string",
                    "risk_tolerance_assessment": "string"
                }},
                "recommendations": {{
                    "immediate_priorities": ["string"],
                    "resource_requirements": "string",
                    "budget_considerations": "string",
                    "timeline_overview": "string"
                }},
                "success_metrics": ["string"],
                "next_steps": ["string"],
                "executive_decision_points": ["string"]
            }}
        }}
        """

        try:
            response = await self._call_gemini(summary_prompt)
            return self._parse_summary_response(response)
        except Exception as e:
            self.logger.error(f"Executive summary creation failed: {e}")
            return self._fallback_executive_summary()

    async def _call_gemini(self, prompt: str) -> str:
        """Call Gemini API with the given prompt."""
        try:
            response = await self.model.generate_content_async(prompt)
            return response.text
        except Exception as e:
            self.logger.error(f"Gemini API call failed: {e}")
            raise AgentError(f"Gemini API error: {e}")

    def _parse_analysis_response(self, response: str, filename: str) -> Dict[str, Any]:
        """Parse document analysis response."""
        try:
            parsed = self._parse_json_response(response)

            # Ensure filename is included
            if "document_analysis" in parsed:
                parsed["document_analysis"]["filename"] = filename

            return parsed
        except Exception as e:
            self.logger.warning(f"Failed to parse analysis response: {e}")
            return self._fallback_document_analysis(filename, "")

    def _parse_extraction_response(self, response: str, filename: str) -> Dict[str, Any]:
        """Parse PDF extraction response."""
        try:
            parsed = self._parse_json_response(response)

            # Ensure filename is included
            if "pdf_extraction" in parsed:
                parsed["pdf_extraction"]["filename"] = filename

            return parsed
        except Exception as e:
            self.logger.warning(f"Failed to parse extraction response: {e}")
            return self._fallback_pdf_extraction(filename)

    def _parse_report_response(self, response: str) -> Dict[str, Any]:
        """Parse report generation response."""
        return self._parse_json_response(response, self._create_default_report_response)

    def _parse_summary_response(self, response: str) -> Dict[str, Any]:
        """Parse executive summary response."""
        return self._parse_json_response(response, self._create_default_summary_response)

    def _parse_json_response(self, response: str, fallback_func=None) -> Dict[str, Any]:
        """Generic JSON response parser."""
        try:
            if response.strip().startswith('{'):
                return json.loads(response)

            json_match = re.search(r'```json\n(.*?)\n```', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group(1))

            json_match = re.search(r'\{.*\}', response, re.DOTALL)
            if json_match:
                return json.loads(json_match.group())

            raise ValueError("No valid JSON found in response")

        except Exception as e:
            self.logger.warning(f"Failed to parse JSON response: {e}")
            if fallback_func:
                return fallback_func()
            return {}

    # Fallback methods
    def _fallback_document_analysis(self, filename: str, content: str) -> Dict[str, Any]:
        """Fallback document analysis."""
        return {
            "document_analysis": {
                "filename": filename,
                "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
                "document_metadata": {
                    "document_type": "Technical Document",
                    "completeness_score": 0.5,
                    "quality_assessment": "Analysis unavailable - using fallback"
                },
                "system_architecture": {
                    "system_name": "Unknown System",
                    "system_description": "System details could not be extracted",
                    "system_components": [],
                    "data_flows": [],
                    "technology_stack": {
                        "programming_languages": [],
                        "frameworks": [],
                        "databases": []
                    }
                },
                "ai_ml_components": {
                    "ai_ml_detected": False,
                    "ai_ml_systems": []
                },
                "analysis_confidence": {
                    "overall_confidence": 0.3,
                    "confidence_factors": ["Fallback analysis used"]
                }
            }
        }

    def _fallback_pdf_extraction(self, filename: str) -> Dict[str, Any]:
        """Fallback PDF extraction."""
        return {
            "pdf_extraction": {
                "filename": filename,
                "extraction_timestamp": datetime.now(timezone.utc).isoformat(),
                "document_metadata": {
                    "title": "Unknown Document",
                    "document_type": "PDF"
                },
                "extracted_content": {
                    "system_name": "Unknown System",
                    "system_description": "Content extraction unavailable",
                    "key_components": [],
                    "technologies_identified": []
                },
                "processing_quality": {
                    "extraction_confidence": 0.3,
                    "content_completeness": 0.3
                }
            }
        }

    def _fallback_report_generation(self, report_type: str) -> Dict[str, Any]:
        """Fallback report generation."""
        return {
            "threat_modeling_report": {
                "report_metadata": {
                    "report_title": f"Threat Modeling Report - {report_type}",
                    "report_type": report_type,
                    "generation_date": datetime.now(timezone.utc).isoformat()
                },
                "executive_summary": {
                    "overview": "Detailed analysis unavailable",
                    "key_findings": ["Report generation using fallback method"],
                    "overall_risk_level": "Unknown"
                },
                "quality_metrics": {
                    "completeness_score": 0.3,
                    "confidence_level": 0.3
                }
            }
        }

    def _fallback_executive_summary(self) -> Dict[str, Any]:
        """Fallback executive summary."""
        return {
            "executive_summary": {
                "summary_title": "Threat Analysis Executive Summary",
                "key_message": "Detailed analysis unavailable",
                "critical_findings": [],
                "recommendations": {
                    "immediate_priorities": ["Review threat analysis system"]
                }
            }
        }

    def _create_default_report_response(self) -> Dict[str, Any]:
        """Create default report response."""
        return {
            "threat_modeling_report": {
                "executive_summary": {
                    "overview": "Report generation unavailable"
                }
            }
        }

    def _create_default_summary_response(self) -> Dict[str, Any]:
        """Create default summary response."""
        return {
            "executive_summary": {
                "summary_title": "Executive Summary",
                "key_message": "Analysis unavailable"
            }
        }

    def _initialize_tools(self) -> None:
        """Initialize Gemini reporting tools and capabilities."""
        self.logger.info("Initializing Gemini reporting capabilities")
        # Gemini agents use the AI model directly, no additional tools needed
        pass
