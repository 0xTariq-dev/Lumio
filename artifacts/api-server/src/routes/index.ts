import { type IRouter, Router } from 'express';
import agentRouter from './agent';
import analyzerRouter from './analyzer';
import explanationsRouter from './explanations';
import healthRouter from './health';

const router: IRouter = Router();

router.use(healthRouter);
router.use(explanationsRouter);
router.use(agentRouter);
router.use(analyzerRouter);

export default router;
