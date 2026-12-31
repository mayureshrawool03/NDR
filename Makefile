.PHONY: install test images
install:
	cd backend && npm ci
	cd frontend && npm ci
test:
	cd backend && npm run typecheck && npm test
	cd frontend && npm run build
	python3 -m compileall -q ml/app collector
images:
	docker build -f docker/backend.Dockerfile -t ndr-backend .
	docker build -f docker/frontend.Dockerfile -t ndr-frontend .
	docker build -f docker/ml.Dockerfile -t ndr-ml .
