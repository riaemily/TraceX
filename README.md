<div align="center">

# TraceX

### AI-Powered Cybersecurity Threat Detection, Investigation and Response Platform

</div>



TraceX is an AI-powered cybersecurity platform designed to detect, classify, investigate, and manage network security threats. It combines machine learning-based intrusion detection with investigation, explainability, risk assessment, event correlation, and incident reporting capabilities.



The platform aims to help security analysts identify suspicious network activities, understand detected threats, assess their severity, and manage incidents through a unified interface.



\---



\## 1. Project Overview



Traditional intrusion detection systems often rely on predefined rules and signatures. While useful, these approaches can struggle to identify complex attack patterns and provide meaningful explanations for detected threats.



TraceX addresses this challenge through a machine learning-driven detection framework integrated with investigation and incident management capabilities.



The platform uses the CIC-IDS2017 dataset to develop and evaluate its threat detection models. Its machine learning pipeline combines binary and multiclass classification with a hybrid classification approach for distinguishing network attack categories.



\## 2. Key Objectives



\- Develop an intelligent network intrusion detection platform.

\- Identify benign and malicious network traffic.

\- Classify detected traffic into multiple attack categories.

\- Improve detection reliability using hybrid machine learning.

\- Provide understandable explanations for threat predictions.

\- Assess threat severity and associated risks.

\- Correlate related security events.

\- Support investigation and incident management.

\- Generate reports to assist cybersecurity analysis.



\## 3. Key Features



| Module | Description |

|---|---|

| Threat Detection | Identifies suspicious and malicious network traffic using trained ML models. |

| Hybrid Classification | Combines multiclass XGBoost classification with specialist classification for selected attack categories. |

| Explainability | Provides prediction explanations through the platform's explainability engine. |

| Risk Assessment | Evaluates detected threats and assigns severity levels. |

| Event Correlation | Identifies relationships between security events. |

| AI Investigation | Supports investigation and analysis of detected threats. |

| Detection History | Maintains records of previous detection activities. |

| Case Management | Organizes security incidents and investigation cases. |

| Response Verification | Supports verification of incident response activities. |

| Reporting | Provides security reporting and report export capabilities. |

| Dashboard | Presents security information and detection statistics through a centralized interface. |



\## 4. Machine Learning Architecture



TraceX uses a hybrid machine learning-based intrusion detection approach.



\### Dataset



The project uses the CIC-IDS2017 dataset, which contains benign network traffic and multiple attack categories.



Dataset preparation involved:

\- Dataset inspection and auditing.

\- Missing-value and infinite-value handling.

\- Duplicate and conflicting-record analysis.

\- Data cleaning and label normalization.

\- Feature preparation and selection.

\- Model training and evaluation.



The final model-ready dataset contains approximately 2.52 million records, with 15 unique classes.



\### Models



The implementation includes:



\- Decision Tree

\- Logistic Regression

\- Random Forest

\- XGBoost

\- Hybrid XGBoost classification

\- Specialist Logistic Regression classification for selected attack categories, including XSS and Brute Force.



The hybrid multiclass model uses 65 selected features.



\### Detection Workflow



1\. Network traffic features are supplied to the detection pipeline.

2\. Input features undergo validation and preprocessing.

3\. The trained machine learning model generates predictions.

4\. The hybrid classification workflow handles selected attack distinctions.

5\. Prediction confidence and calibration are considered.

6\. Threat explanations and risk assessment are generated.

7\. Results are made available through the TraceX interface.



\## 5. Technology Stack



\### Backend

\- Python

\- Django

\- Django REST Framework



\### Frontend

\- React.js

\- Vite

\- JavaScript

\- Tailwind CSS

\- CSS



\### Database

\- MySQL (configured through environment variables)



\### Machine Learning and Data Processing

\- Scikit-learn

\- XGBoost

\- Pandas

\- NumPy

\- Joblib



\### Reporting

\- ReportLab



\## 6. System Architecture



TraceX follows a modular architecture consisting of the following major layers:



1\. \*\*Frontend Layer:\*\* React-based dashboard and user interface.

2\. \*\*API and Backend Layer:\*\* Django services and REST API endpoints.

3\. \*\*Machine Learning Layer:\*\* Feature processing, prediction, classification, and confidence calibration.

4\. \*\*Investigation and Risk Layer:\*\* Explainability, event correlation, threat assessment, and incident investigation.

5\. \*\*Data and Reporting Layer:\*\* Database operations, detection history, case records, and report generation.



\## 7. Project Structure



```text

TraceX/

│

├── backend/

│   ├── detection\_api/

│   ├── tracex\_backend/

│   └── manage.py

│

├── frontend/

│   ├── public/

│   ├── src/

│   ├── package.json

│   └── vite.config.js

│

├── models/

│   ├── binary/

│   ├── multiclass/

│   ├── multiclass\_hybrid/

│   ├── multiclass\_improved/

│   └── pairwise\_xss\_bruteforce/

│

├── scripts/

│   ├── data preparation

│   ├── dataset auditing

│   ├── model training

│   └── model evaluation

│

├── src/

│   └── detection/

│

├── requirements.txt

└── .gitignore

```



\## 8. Installation and Setup



\### Prerequisites



\- Python 3.11 or a compatible version.

\- Node.js and npm.

\- MySQL.

\- Git.



\### Step 1: Clone the repository



```bash

git clone https://github.com/YOUR\_USERNAME/TraceX.git

cd TraceX

```



\### Step 2: Backend setup



Create and activate a Python virtual environment:



```bash

python -m venv proenv

```



Windows PowerShell:



```powershell

.\\proenv\\Scripts\\Activate.ps1

```



Install Python dependencies:



```bash

pip install -r requirements.txt

```



\### Step 3: Configure environment variables



Create a `.env` file inside the `backend/` directory.



Configure the following variables using your own local database credentials:



```env

DB\_NAME=your\_database\_name

DB\_USER=your\_database\_user

DB\_PASSWORD=your\_database\_password

DB\_HOST=localhost

DB\_PORT=3306



DJANGO\_SECRET\_KEY=your\_generated\_secret\_key

DJANGO\_DEBUG=True

DJANGO\_ALLOWED\_HOSTS=localhost,127.0.0.1

```



Never upload your `.env` file or share production credentials.



\### Step 4: Database setup



Create the required MySQL database and ensure the database configuration matches your environment.



Run migrations:



```bash

python backend/manage.py migrate

```



\### Step 5: Start the backend



```bash

python backend/manage.py runserver

```



The backend development server runs at:



```text

http://127.0.0.1:8000/

```



\### Step 6: Frontend setup



Open another terminal:



```bash

cd frontend

npm install

npm run dev

```



The Vite development server will display its local URL in the terminal.



\## 9. Model Artifacts



Pre-trained model artifacts are maintained in the `models/` directory.



The repository includes trained binary, multiclass, hybrid, and specialist model artifacts.



The CIC-IDS2017 dataset itself is not included in the Git repository. Dataset acquisition and preparation scripts are available under `scripts/`.



\## 10. Security Considerations



\- Credentials are maintained outside source code using environment variables.

\- Environment files and local database files are excluded through `.gitignore`.

\- Development configuration should be changed before production deployment.

\- Access control and authentication should be configured appropriately for deployment.



\## 11. Future Enhancements



Potential extensions include:



\- Integration with real-time network traffic monitoring.

\- Further improvement of model explainability.

\- Enhanced automated incident response workflows.

\- Advanced threat intelligence integration.

\- Production deployment and scalability improvements.



\## 12. Contributors



TraceX is developed as an academic and technical cybersecurity project.



Contributions, suggestions, and improvements are welcome through GitHub collaboration and pull requests.



\## License



A license has not yet been specified for this repository. All rights and permissions remain subject to the repository owner's decision.

