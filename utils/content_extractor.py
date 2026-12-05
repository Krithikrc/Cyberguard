import os
import re
import io
import magic
import requests
import pytesseract
from PIL import Image, UnidentifiedImageError, ImageEnhance, ImageFilter
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import PyPDF2
from docx import Document
import openpyxl
import qrcode
from qrcode.exceptions import DataOverflowError
import cv2
import numpy as np
from typing import Dict, Any, Optional, Tuple, Union
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Tesseract configuration
TESSERACT_ENABLED = False
try:
    # Try to find Tesseract in common locations
    tesseract_paths = [
        r'C:\Program Files\Tesseract-OCR\tesseract.exe',
        r'C:\Program Files (x86)\Tesseract-OCR\tesseract.exe',
        r'C:\Program Files\Tesseract\tesseract.exe'
    ]
    
    # Check if Tesseract is in PATH
    tesseract_found = None
    try:
        tesseract_found = pytesseract.get_tesseract_version()
        TESSERACT_ENABLED = True
        logger.info(f"Tesseract OCR found (v{'.'.join(map(str, tesseract_found))})")
    except (pytesseract.TesseractNotFoundError, Exception) as e:
        # Try to find Tesseract in common locations
        for path in tesseract_paths:
            if os.path.exists(path):
                pytesseract.pytesseract.tesseract_cmd = path
                try:
                    tesseract_found = pytesseract.get_tesseract_version()
                    TESSERACT_ENABLED = True
                    logger.info(f"Tesseract OCR found at {path} (v{'.'.join(map(str, tesseract_found))})")
                    break
                except:
                    continue
    
    if not TESSERACT_ENABLED:
        logger.warning("""
        Tesseract OCR is not installed or not found in PATH. 
        For better text extraction from images, please install Tesseract OCR:
        Windows: https://github.com/UB-Mannheim/tesseract/wiki
        macOS: brew install tesseract
        Linux: sudo apt-get install tesseract-ocr
        """)

except Exception as e:
    logger.warning(f"Error initializing Tesseract OCR: {str(e)}")
    TESSERACT_ENABLED = False

class ContentExtractor:
    def __init__(self):
        self.mime = magic.Magic(mime=True)
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })

    def extract_content(self, input_type: str, input_data: Any) -> Dict[str, Any]:
        try:
            if input_type == 'url':
                return self._extract_from_url(input_data)
            elif input_type == 'text':
                return self._extract_from_text(input_data)
            elif input_type == 'image':
                return self._extract_from_image(input_data)
            elif input_type == 'file':
                return self._extract_from_file(input_data)
            elif input_type == 'qrcode':
                return self._extract_qr_code(input_data)
            else:
                raise ValueError(f"Unsupported input type: {input_type}")
                
        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'content': None,
                'metadata': {}
            }

    def _extract_from_url(self, url: str) -> Dict[str, Any]:
        try:
            parsed = urlparse(url)
            if not all([parsed.scheme, parsed.netloc]):
                raise ValueError("Invalid URL format")
                
            response = self.session.get(url, timeout=10)
            response.raise_for_status()
            
            soup = BeautifulSoup(response.text, 'html.parser')
            
            content = {
                'title': soup.title.string if soup.title else "No title",
                'text': soup.get_text(),
                'images': [img.get('src') for img in soup.find_all('img') if img.get('src')],
                'links': [a.get('href') for a in soup.find_all('a') if a.get('href')],
                'domain': parsed.netloc,
                'path': parsed.path,
                'query_params': dict(urlparse.parse_qsl(parsed.query)),
                'content_type': response.headers.get('content-type')
            }
            
            return {
                'success': True,
                'content': content,
                'metadata': {
                    'url': url,
                    'status_code': response.status_code,
                    'content_length': len(response.content)
                }
            }
            
        except Exception as e:
            raise Exception(f"Error extracting URL content: {str(e)}")

    def _extract_from_text(self, text: str) -> Dict[str, Any]:
        try:
            content = {
                'text': text,
                'word_count': len(text.split()),
                'char_count': len(text),
                'lines': text.split('\n'),
                'has_urls': bool(re.search(r'https?://', text)),
                'has_emails': bool(re.search(r'[\w.+-]+@[\w-]+\.(?:[\w.-]+)', text))
            }
            
            return {
                'success': True,
                'content': content,
                'metadata': {
                    'type': 'text',
                    'length': len(text)
                }
            }
            
        except Exception as e:
            raise Exception(f"Error extracting text content: {str(e)}")

    def _extract_from_image(self, image_data: Union[str, bytes]) -> Dict[str, Any]:
        try:
            # Handle both file path and file object
            if isinstance(image_data, str):
                # If path, open the file
                image = Image.open(image_data)
                file_size = os.path.getsize(image_data)
                mime_type = self.mime.from_file(image_data)
            else:
                # If file object, use it directly
                image = Image.open(io.BytesIO(image_data))
                file_size = len(image_data)
                mime_type = self.mime.from_buffer(image_data)
            
            # Convert PIL image to OpenCV format
            img_cv = cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)
            
            # Create a copy of the image for drawing
            img_with_boxes = img_cv.copy()
            
            # Convert to grayscale
            gray = cv2.cvtColor(img_cv, cv2.COLOR_BGR2GRAY)
            
            # Apply thresholding to get binary image
            _, thresh = cv2.threshold(gray, 127, 255, cv2.THRESH_BINARY)
            
            # Find contours
            contours, _ = cv2.findContours(thresh, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
            
            # Initialize content dictionary
            content = {
                'format': image.format,
                'size': image.size,
                'mode': image.mode,
                'text': '',
                'words': 0,
                'has_text': False,
                'text_regions': [],
                'image_with_boxes': None  # Will store base64 encoded image with boxes
            }
            
            # Try to find text regions
            for contour in contours:
                # Get bounding box
                x, y, w, h = cv2.boundingRect(contour)
                
                # Filter out small regions (likely not text)
                if w > 10 and h > 10:  # Adjust these values as needed
                    # Draw rectangle on image copy
                    cv2.rectangle(img_with_boxes, (x, y), (x+w, y+h), (0, 255, 0), 2)
                    
                    # Extract text from region
                    try:
                        region = gray[y:y+h, x:x+w]
                        
                        # Preprocess the region for better text detection
                        region = cv2.resize(region, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
                        region = cv2.GaussianBlur(region, (3, 3), 0)
                        _, region = cv2.threshold(region, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
                        
                        # Try to extract text if Tesseract is available
                        extracted_text = ''
                        if TESSERACT_ENABLED:
                            try:
                                # Try different page segmentation modes
                                for psm in [6, 7, 11, 12]:
                                    try:
                                        text = pytesseract.image_to_string(
                                            region,
                                            config=f'--psm {psm} --oem 3 -c preserve_interword_spaces=1',
                                            lang='eng'
                                        ).strip()
                                        if text and len(text) > len(extracted_text):
                                            extracted_text = text
                                    except Exception as e:
                                        logger.debug(f"Tesseract PSM {psm} failed: {str(e)}")
                                        continue
                            except Exception as e:
                                logger.warning(f"Tesseract OCR failed: {str(e)}")
                        
                        # If no text was extracted with Tesseract, use a simple approach
                        if not extracted_text:
                            # Calculate region properties
                            region_area = w * h
                            region_ratio = w / h if h > 0 else 0
                            
                            # Simple heuristic: if the region has a text-like aspect ratio
                            if 0.5 < region_ratio < 10 and 100 < region_area < (img_cv.shape[0] * img_cv.shape[1] * 0.5):
                                extracted_text = f"[Text Region {len(content['text_regions']) + 1}]"
                        
                        if extracted_text:  # Only add region if we actually extracted text
                            content['text_regions'].append({
                                'x': x,
                                'y': y,
                                'width': w,
                                'height': h,
                                'area': w * h,
                                'text': extracted_text,
                                'is_text': True,
                                'confidence': 0.8 if TESSERACT_ENABLED and extracted_text.startswith('[') else 0.5
                            })
                            content['text'] += f"\n{extracted_text}"
                            content['words'] += len(extracted_text.split())
                            content['has_text'] = True
                            
                    except Exception as e:
                        logger.warning(f"Text extraction failed for region at ({x},{y}): {str(e)}")
                        continue
            
            # Convert image with boxes to base64
            if content['text_regions']:
                # Convert OpenCV image to PIL format
                img_pil = Image.fromarray(cv2.cvtColor(img_with_boxes, cv2.COLOR_BGR2RGB))
                
                # Save to BytesIO
                img_byte_arr = io.BytesIO()
                img_pil.save(img_byte_arr, format='PNG')
                
                # Get base64 encoding
                content['image_with_boxes'] = base64.b64encode(img_byte_arr.getvalue()).decode('utf-8')
            
            # Basic text detection
            content['has_text'] = bool(content['text_regions'])
            content['words'] = len(content['text_regions'])
            
            exif_data = image._getexif()
            if exif_data:
                content['exif'] = exif_data
            
            return {
                'success': True,
                'content': content,
                'metadata': {
                    'file_size': file_size,
                    'mime_type': mime_type
                }
            }
            
        except UnidentifiedImageError:
            raise Exception("Not a valid image file")
        except Exception as e:
            raise Exception(f"Error extracting image content: {str(e)}")

    def _extract_from_file(self, file_data: Union[str, bytes]) -> Dict[str, Any]:
        try:
            # Handle both file path and file object
            if isinstance(file_data, str):
                # If path, open the file
                mime_type = self.mime.from_file(file_data)
                file_size = os.path.getsize(file_data)
                
                # Read file content based on type
                with open(file_data, 'rb') as file:
                    if mime_type == 'application/pdf':
                        pdf_reader = PyPDF2.PdfReader(file)
                        content = {
                            'text': "\n".join(page.extract_text() for page in pdf_reader.pages),
                            'num_pages': len(pdf_reader.pages),
                            'metadata': pdf_reader.metadata
                        }
                    elif mime_type == 'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
                        doc = Document(file_data)
                        content = {
                            'text': "\n".join(p.text for p in doc.paragraphs),
                            'num_paragraphs': len(doc.paragraphs)
                        }
                    elif mime_type == 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet':
                        workbook = openpyxl.load_workbook(file_data)
                        content = {
                            'sheets': []
                        }
                        for sheet in workbook.sheetnames:
                            current_sheet = {
                                'name': sheet,
                                'rows': []
                            }
                            ws = workbook[sheet]
                            for row in ws.iter_rows(values_only=True):
                                current_sheet['rows'].append(row)
                            content['sheets'].append(current_sheet)
                    else:
                        content = {'mime_type': mime_type}
            else:
                # If file object, use it directly
                mime_type = self.mime.from_buffer(file_data)
                file_size = len(file_data)
                
                # For now, just return basic info for file objects
                content = {
                    'mime_type': mime_type
                }
            
            return {
                'success': True,
                'content': content,
                'metadata': {
                    'file_size': file_size,
                    'mime_type': mime_type
                }
            }
            
        except Exception as e:
            raise Exception(f"Error extracting file content: {str(e)}")

    def _extract_qr_code(self, image_data: Union[str, bytes]) -> Dict[str, Any]:
        try:
            # Handle both file path and file object
            if isinstance(image_data, str):
                # If path, load image
                img = cv2.imread(image_data)
                if img is None:
                    raise Exception("Could not read QR code image")
                file_size = os.path.getsize(image_data)
                mime_type = self.mime.from_file(image_data)
            else:
                # If file object, use it directly
                # Convert bytes to numpy array
                nparr = np.frombuffer(image_data, np.uint8)
                img = cv2.imdecode(nparr, cv2.IMREAD_GRAYSCALE)
                if img is None:
                    raise Exception("Could not decode QR code image")
                file_size = len(image_data)
                mime_type = self.mime.from_buffer(image_data)
            
            # Create QR code detector
            detector = cv2.QRCodeDetector()
            
            # Detect and decode
            data, points, _ = detector.detectAndDecode(img)
            
            if data:
                content = {
                    'data': data,
                    'type': 'QR_CODE',
                    'points': points.tolist() if points is not None else []
                }
                return {
                    'success': True,
                    'content': content,
                    'metadata': {
                        'file_size': os.path.getsize(image_path),
                        'mime_type': self.mime.from_file(image_path)
                    }
                }
            
            raise Exception("No QR code found in image")
            
        except Exception as e:
            raise Exception(f"Error extracting QR code content: {str(e)}")
